use crate::{
    model::{
        compute_evidence_digest, is_valid_github_sha1, is_valid_name, parse_github_workflow_path,
        parse_owner_repo, validate_serialized_evidence, AdverseReason, ApiObservationProof,
        AuthMode, CiError, CiEvidenceLimits, CiEvidenceRecord, CiEvidenceRequest, CiEvidenceStatus,
        EvidenceAuthority, EvidenceOrigin, ObservedJobEvidence, ObservedStepEvidence,
        PaginationSummary, TransportTrust, VerifyEvidenceResult, CI_EVIDENCE_CONTRACT_ID,
        CI_EVIDENCE_CONTRACT_VERSION, DIGEST_ALGORITHM, GITHUB_API_ORIGIN, GITHUB_API_VERSION,
        NON_CLAIMS,
    },
    pagination::{parse_next_link, validate_next_page_url_with_page_size},
    transport::{GitHubTransport, HttpResponse},
};
use aivogt_assurance_core::json_strict::parse_strict_json;
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

const COMPLETED_STATUS: &str = "completed";
const SUCCESS_CONCLUSION: &str = "success";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportedCiBundle {
    pub bundle_version: String,
    pub source_declaration: String,
    pub repository_response: Value,
    pub runs_pages: Vec<ImportedRunsPage>,
    pub run_response: Value,
    pub attempt_response: Value,
    pub jobs_pages: Vec<ImportedJobsPage>,
    #[serde(default)]
    pub post_jobs_run_response: Option<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportedRunsPage {
    pub page: usize,
    pub total_count: u64,
    pub workflow_runs: Vec<Value>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportedJobsPage {
    pub page: usize,
    pub total_count: u64,
    pub jobs: Vec<Value>,
}

#[derive(Debug)]
struct RepoMeta {
    id: u64,
    full_name: String,
    private: bool,
}

#[derive(Debug)]
struct RunRecord {
    id: u64,
    name: String,
    workflow_id: u64,
    path: String,
    head_sha: String,
    run_number: u64,
    run_attempt: u64,
    event: String,
    status: String,
    conclusion: Option<String>,
    repository_id: u64,
    repository_full_name: String,
    head_repository_id: Option<u64>,
    url: String,
    html_url: String,
}

#[derive(Debug)]
struct StepRecord {
    number: u64,
    name: String,
    status: String,
    conclusion: Option<String>,
}

#[derive(Debug)]
struct JobRecord {
    id: u64,
    name: String,
    run_id: u64,
    run_attempt: u64,
    head_sha: String,
    status: String,
    conclusion: Option<String>,
    run_url: String,
    steps: Vec<StepRecord>,
}

/// Performs live read-only observation against the official GitHub Actions REST API.
pub fn observe_github_ci(
    transport: &dyn GitHubTransport,
    request: &CiEvidenceRequest,
    limits: &CiEvidenceLimits,
) -> Result<CiEvidenceRecord, CiError> {
    let (owner, repo) = request.validate()?;
    let deadline = Instant::now() + Duration::from_secs(limits.total_timeout_secs.max(1));
    let mut aggregate_bytes = 0usize;
    let mut raw_response_sha256s = Vec::new();
    let mut api_request_ids = Vec::new();

    // 1. Fetch canonical repository metadata and enforce repo ID + private access policy.
    let repo_url = format!("{GITHUB_API_ORIGIN}/repos/{owner}/{repo}");
    let repo_resp = fetch_verified_json(
        transport,
        &repo_url,
        limits,
        &mut aggregate_bytes,
        deadline,
        &mut raw_response_sha256s,
        &mut api_request_ids,
    )?;
    let repo_meta = parse_repo_meta(&repo_resp.json, request)?;

    // 2. Fetch paginated workflow runs for exact head_sha.
    let runs_suffix = "/actions/runs";
    let first_runs_url = format!(
        "{GITHUB_API_ORIGIN}/repos/{}{runs_suffix}?head_sha={}&per_page={}&page=1",
        repo_meta.full_name, request.commit_sha, limits.per_page
    );
    let (runs_pages_values, runs_pagination) = fetch_paginated_collection(
        transport,
        &first_runs_url,
        &repo_meta,
        runs_suffix,
        "workflow_runs",
        Some(&request.commit_sha),
        limits,
        &mut aggregate_bytes,
        deadline,
        &mut raw_response_sha256s,
        &mut api_request_ids,
    )?;
    let all_runs = parse_all_runs(&runs_pages_values, &repo_meta, &request.commit_sha)?;

    // 3. Resolve exact matching run_id (fail closed if missing or ambiguous).
    let (selected_summary, sibling_count) = select_target_run(&all_runs, request)?;
    let selected_run_id = selected_summary.id;
    validate_run_binding(selected_summary, &repo_meta, request, selected_run_id)?;

    // 4. Fetch authoritative latest run record (detects stale/superseded reruns).
    let run_url = format!(
        "{GITHUB_API_ORIGIN}/repos/{}/actions/runs/{selected_run_id}",
        repo_meta.full_name
    );
    let latest_run_resp = fetch_verified_json(
        transport,
        &run_url,
        limits,
        &mut aggregate_bytes,
        deadline,
        &mut raw_response_sha256s,
        &mut api_request_ids,
    )?;
    let latest_run = parse_run_record(&latest_run_resp.json)?;
    validate_run_binding(&latest_run, &repo_meta, request, selected_run_id)?;
    validate_matching_workflow_paths(
        &[&selected_summary.path, &latest_run.path],
        &request.commit_sha,
    )?;
    if latest_run.event != selected_summary.event {
        return Err(CiError::RunIdMismatch);
    }
    if latest_run.run_attempt < selected_summary.run_attempt
        || latest_run.workflow_id != selected_summary.workflow_id
        || latest_run.run_number != selected_summary.run_number
    {
        return Err(CiError::AttemptMismatch);
    }
    let target_attempt = match request.expected_attempt {
        Some(expected) => {
            if expected != latest_run.run_attempt {
                return Err(CiError::AttemptMismatch);
            }
            expected
        }
        None => latest_run.run_attempt,
    };

    if selected_summary.run_attempt == latest_run.run_attempt
        && selected_summary.status == COMPLETED_STATUS
        && selected_summary.conclusion.as_deref() != Some(SUCCESS_CONCLUSION)
    {
        verify_completed_success(
            &selected_summary.status,
            selected_summary.conclusion.as_deref(),
        )?;
    }

    // Fail closed immediately if the authoritative latest run itself is not completed/success.
    verify_completed_success(&latest_run.status, latest_run.conclusion.as_deref())?;

    // 5. Fetch explicit attempt record.
    let attempt_url = format!(
        "{GITHUB_API_ORIGIN}/repos/{}/actions/runs/{selected_run_id}/attempts/{target_attempt}",
        repo_meta.full_name
    );
    let attempt_resp = fetch_verified_json(
        transport,
        &attempt_url,
        limits,
        &mut aggregate_bytes,
        deadline,
        &mut raw_response_sha256s,
        &mut api_request_ids,
    )?;
    let attempt_run = parse_run_record(&attempt_resp.json)?;
    validate_attempt_consistency(
        selected_summary,
        &latest_run,
        &attempt_run,
        &repo_meta,
        request,
        target_attempt,
    )?;

    // 6. Fetch all paginated jobs for the exact run attempt.
    let jobs_suffix = format!("/actions/runs/{selected_run_id}/attempts/{target_attempt}/jobs");
    let first_jobs_url = format!(
        "{GITHUB_API_ORIGIN}/repos/{}{jobs_suffix}?per_page={}&page=1",
        repo_meta.full_name, limits.per_page
    );
    let (jobs_pages_values, jobs_pagination) = fetch_paginated_collection(
        transport,
        &first_jobs_url,
        &repo_meta,
        &jobs_suffix,
        "jobs",
        None,
        limits,
        &mut aggregate_bytes,
        deadline,
        &mut raw_response_sha256s,
        &mut api_request_ids,
    )?;
    let all_jobs = parse_all_jobs(
        &jobs_pages_values,
        &repo_meta,
        selected_run_id,
        target_attempt,
        &request.commit_sha,
    )?;

    // 7. Verify run, job, and step statuses/conclusions fail-closed.
    let (verified_jobs, skipped_non_required_jobs) =
        verify_run_and_jobs(&attempt_run, &all_jobs, request)?;

    // 8. Re-fetch latest run detail AFTER all jobs finish reading to detect race reruns
    //    (superseded attempt) or non-success transitions during observation.
    //    GitHub REST API does not provide an atomic multi-endpoint snapshot; this bounds
    //    the observation to the final post-jobs run snapshot.
    let post_jobs_run_resp = fetch_verified_json(
        transport,
        &run_url,
        limits,
        &mut aggregate_bytes,
        deadline,
        &mut raw_response_sha256s,
        &mut api_request_ids,
    )?;
    let post_jobs_run = parse_run_record(&post_jobs_run_resp.json)?;
    validate_post_jobs_latest_run(
        selected_summary,
        &latest_run,
        &attempt_run,
        &post_jobs_run,
        &repo_meta,
        request,
        target_attempt,
    )?;

    let observed_at = OffsetDateTime::now_utc()
        .replace_nanosecond(0)
        .map_err(|_| CiError::InvalidPayload)?
        .format(&Rfc3339)
        .map_err(|_| CiError::InvalidPayload)?;

    let mut record = build_record(
        EvidenceOrigin::GithubApiLiveObservation,
        TransportTrust::DirectHttpsOfficialGithubApi,
        CiEvidenceStatus::ObservedCiPass,
        ApiObservationProof::ObservedFromGithubApi,
        EvidenceAuthority::CiObservationOnly,
        transport.auth_mode(),
        Some(observed_at),
        &repo_meta,
        &request.workflow_path,
        &attempt_run,
        post_jobs_run.run_attempt,
        sibling_count,
        skipped_non_required_jobs,
        runs_pagination,
        jobs_pagination,
        verified_jobs,
        raw_response_sha256s,
        None,
        api_request_ids,
    )?;

    // Defensive guard: never allow any secret token to appear in serialized output.
    if let Some(secret) = transport.secret_token() {
        let serialized = serde_json::to_string(&record).map_err(|_| CiError::InvalidPayload)?;
        if serialized.contains(secret) {
            return Err(CiError::SecretLeakPrevented);
        }
    }
    // Re-confirm digest consistency before emitting.
    record.evidence_digest = compute_evidence_digest(&record)?;
    Ok(record)
}

/// Validates an unauthenticated caller-supplied local JSON bundle.
///
/// Even when every repo/SHA/workflow/run/attempt/job/step/pagination check
/// passes internally, imported local JSON cannot prove GitHub API origin and
/// therefore ALWAYS produces `status: UNVERIFIED` and
/// `evidence_origin: IMPORTED_UNAUTHENTICATED_JSON`.
pub fn import_github_ci_bundle(
    raw_bundle: &str,
    request: &CiEvidenceRequest,
    limits: &CiEvidenceLimits,
) -> Result<CiEvidenceRecord, CiError> {
    let _ = request.validate()?;
    if raw_bundle.len() > limits.max_aggregate_bytes {
        return Err(CiError::ResponseLimitExceeded);
    }
    let bundle_digest = sha256_hex(raw_bundle.as_bytes());
    let parsed_val = parse_strict_json(raw_bundle, limits.max_json_depth)
        .map_err(|_| CiError::InvalidPayload)?;
    let bundle: ImportedCiBundle =
        serde_json::from_value(parsed_val).map_err(|_| CiError::InvalidPayload)?;

    if bundle.bundle_version != CI_EVIDENCE_CONTRACT_VERSION
        || bundle.source_declaration != "unauthenticated-exported-github-api-json"
    {
        return Err(CiError::InvalidPayload);
    }

    let repo_meta = parse_repo_meta(&bundle.repository_response, request)?;

    // Validate runs pages with the exact same pagination invariants as live API.
    let (all_run_vals, runs_pagination) = validate_imported_runs_pages(&bundle.runs_pages, limits)?;
    let all_runs = parse_all_runs(&all_run_vals, &repo_meta, &request.commit_sha)?;
    let (selected_summary, sibling_count) = select_target_run(&all_runs, request)?;
    let selected_run_id = selected_summary.id;
    validate_run_binding(selected_summary, &repo_meta, request, selected_run_id)?;

    let latest_run = parse_run_record(&bundle.run_response)?;
    validate_run_binding(&latest_run, &repo_meta, request, selected_run_id)?;
    validate_matching_workflow_paths(
        &[&selected_summary.path, &latest_run.path],
        &request.commit_sha,
    )?;
    if latest_run.event != selected_summary.event {
        return Err(CiError::RunIdMismatch);
    }
    if latest_run.run_attempt < selected_summary.run_attempt
        || latest_run.workflow_id != selected_summary.workflow_id
        || latest_run.run_number != selected_summary.run_number
    {
        return Err(CiError::AttemptMismatch);
    }
    let target_attempt = match request.expected_attempt {
        Some(expected) => {
            if expected != latest_run.run_attempt {
                return Err(CiError::AttemptMismatch);
            }
            expected
        }
        None => latest_run.run_attempt,
    };

    if selected_summary.run_attempt == latest_run.run_attempt {
        verify_completed_success(
            &selected_summary.status,
            selected_summary.conclusion.as_deref(),
        )?;
    }

    verify_completed_success(&latest_run.status, latest_run.conclusion.as_deref())?;

    let attempt_run = parse_run_record(&bundle.attempt_response)?;
    validate_attempt_consistency(
        selected_summary,
        &latest_run,
        &attempt_run,
        &repo_meta,
        request,
        target_attempt,
    )?;

    let (all_job_vals, jobs_pagination) = validate_imported_jobs_pages(&bundle.jobs_pages, limits)?;
    let all_jobs = parse_all_jobs(
        &all_job_vals,
        &repo_meta,
        selected_run_id,
        target_attempt,
        &request.commit_sha,
    )?;

    let (verified_jobs, skipped_non_required_jobs) =
        verify_run_and_jobs(&attempt_run, &all_jobs, request)?;

    if let Some(ref post_val) = bundle.post_jobs_run_response {
        let post_jobs_run = parse_run_record(post_val)?;
        validate_post_jobs_latest_run(
            selected_summary,
            &latest_run,
            &attempt_run,
            &post_jobs_run,
            &repo_meta,
            request,
            target_attempt,
        )?;
    }

    let mut raw_digests = Vec::new();
    raw_digests.push(canonical_value_sha256(&bundle.repository_response)?);
    for page in &bundle.runs_pages {
        let v = serde_json::json!({
            "total_count": page.total_count,
            "workflow_runs": page.workflow_runs,
        });
        raw_digests.push(canonical_value_sha256(&v)?);
    }
    raw_digests.push(canonical_value_sha256(&bundle.run_response)?);
    raw_digests.push(canonical_value_sha256(&bundle.attempt_response)?);
    for page in &bundle.jobs_pages {
        let v = serde_json::json!({
            "total_count": page.total_count,
            "jobs": page.jobs,
        });
        raw_digests.push(canonical_value_sha256(&v)?);
    }
    if let Some(ref post_val) = bundle.post_jobs_run_response {
        raw_digests.push(canonical_value_sha256(post_val)?);
    }

    build_record(
        EvidenceOrigin::ImportedUnauthenticatedJson,
        TransportTrust::UnauthenticatedLocalJson,
        CiEvidenceStatus::Unverified,
        ApiObservationProof::Unverified,
        EvidenceAuthority::UnauthenticatedImportOnly,
        AuthMode::NoneLocalImport,
        None,
        &repo_meta,
        &request.workflow_path,
        &attempt_run,
        latest_run.run_attempt,
        sibling_count,
        skipped_non_required_jobs,
        runs_pagination,
        jobs_pagination,
        verified_jobs,
        raw_digests,
        Some(bundle_digest),
        Vec::new(),
    )
}

/// Validates a serialized CI evidence record (structure, invariants, provenance boundary, JCS digest).
pub fn verify_ci_evidence_str(raw: &str) -> Result<VerifyEvidenceResult, CiError> {
    validate_serialized_evidence(raw)
}

#[allow(clippy::too_many_arguments)]
fn build_record(
    evidence_origin: EvidenceOrigin,
    transport_trust: TransportTrust,
    status: CiEvidenceStatus,
    api_observation_proof: ApiObservationProof,
    authority: EvidenceAuthority,
    auth_mode: AuthMode,
    observed_at: Option<String>,
    repo_meta: &RepoMeta,
    canonical_workflow_path: &str,
    attempt_run: &RunRecord,
    latest_run_attempt: u64,
    sibling_runs_for_sha_and_workflow: u64,
    skipped_non_required_jobs: u64,
    runs_pagination: PaginationSummary,
    jobs_pagination: PaginationSummary,
    required_jobs: Vec<ObservedJobEvidence>,
    raw_response_sha256s: Vec<String>,
    imported_bundle_sha256: Option<String>,
    api_request_ids: Vec<String>,
) -> Result<CiEvidenceRecord, CiError> {
    let mut record = CiEvidenceRecord {
        contract_id: CI_EVIDENCE_CONTRACT_ID.to_owned(),
        contract_version: CI_EVIDENCE_CONTRACT_VERSION.to_owned(),
        evidence_origin,
        transport_trust,
        status,
        api_observation_proof,
        authority,
        core_verdict_impact: "NONE".to_owned(),
        software_correctness_claim: "NONE".to_owned(),
        auth_mode,
        token_redacted: true,
        observed_at,
        api_origin: GITHUB_API_ORIGIN.to_owned(),
        api_version: GITHUB_API_VERSION.to_owned(),
        repository_full_name: repo_meta.full_name.clone(),
        repository_id: repo_meta.id,
        repository_private: repo_meta.private,
        commit_sha: attempt_run.head_sha.clone(),
        workflow_path: canonical_workflow_path.to_owned(),
        workflow_id: attempt_run.workflow_id,
        workflow_name: attempt_run.name.clone(),
        run_id: attempt_run.id,
        run_number: attempt_run.run_number,
        run_attempt: attempt_run.run_attempt,
        latest_run_attempt,
        is_rerun: attempt_run.run_attempt > 1,
        event: attempt_run.event.clone(),
        run_status: attempt_run.status.clone(),
        run_conclusion: attempt_run
            .conclusion
            .clone()
            .ok_or(CiError::PendingOrIncomplete)?,
        sibling_runs_for_sha_and_workflow,
        skipped_non_required_jobs,
        runs_pagination,
        jobs_pagination,
        required_jobs,
        raw_response_sha256s,
        imported_bundle_sha256,
        api_request_ids,
        non_claims: NON_CLAIMS.iter().map(|s| (*s).to_owned()).collect(),
        evidence_digest_algorithm: DIGEST_ALGORITHM.to_owned(),
        evidence_digest: String::new(),
    };
    record.evidence_digest = compute_evidence_digest(&record)?;
    Ok(record)
}

struct VerifiedJsonResponse {
    json: Value,
    link_header: Option<String>,
}

fn fetch_verified_json(
    transport: &dyn GitHubTransport,
    url: &str,
    limits: &CiEvidenceLimits,
    aggregate_bytes: &mut usize,
    deadline: Instant,
    raw_digests: &mut Vec<String>,
    request_ids: &mut Vec<String>,
) -> Result<VerifiedJsonResponse, CiError> {
    let remaining_budget = limits.max_aggregate_bytes.saturating_sub(*aggregate_bytes);
    if remaining_budget == 0 {
        return Err(CiError::ResponseLimitExceeded);
    }
    let page_cap = limits.max_response_bytes.min(remaining_budget);
    let resp = transport.get(url, page_cap, deadline)?;
    classify_http_status(&resp)?;

    let content_type = resp
        .header("content-type")
        .ok_or(CiError::ApiProtocolViolation)?;
    if !content_type
        .split(';')
        .next()
        .is_some_and(|media| media.trim().eq_ignore_ascii_case("application/json"))
    {
        return Err(CiError::ApiProtocolViolation);
    }
    if let Some(api_ver) = resp.header("x-github-api-version-selected") {
        if api_ver != GITHUB_API_VERSION {
            return Err(CiError::ApiProtocolViolation);
        }
    }

    *aggregate_bytes = aggregate_bytes
        .checked_add(resp.body.len())
        .ok_or(CiError::ResponseLimitExceeded)?;
    if *aggregate_bytes > limits.max_aggregate_bytes {
        return Err(CiError::ResponseLimitExceeded);
    }
    raw_digests.push(sha256_hex(&resp.body));
    if let Some(req_id) = resp.header("x-github-request-id") {
        if !req_id.is_empty() && req_id.len() <= 128 && !req_id.chars().any(|c| c.is_control()) {
            request_ids.push(req_id.to_owned());
        }
    }

    let body_str = std::str::from_utf8(&resp.body).map_err(|_| CiError::InvalidPayload)?;
    let json =
        parse_strict_json(body_str, limits.max_json_depth).map_err(|_| CiError::InvalidPayload)?;
    let link_header = resp.header("link").map(str::to_owned);
    Ok(VerifiedJsonResponse { json, link_header })
}

fn classify_http_status(resp: &HttpResponse) -> Result<(), CiError> {
    match resp.status {
        200 => Ok(()),
        300..=399 => Err(CiError::ApiRedirectDenied),
        401 => Err(CiError::ApiForbiddenOrUnauthorized),
        403 => {
            if resp.header("x-ratelimit-remaining") == Some("0") {
                Err(CiError::ApiRateLimited)
            } else {
                Err(CiError::ApiForbiddenOrUnauthorized)
            }
        }
        404 => Err(CiError::ApiNotFound),
        429 => Err(CiError::ApiRateLimited),
        500..=599 => Err(CiError::ApiTransportFailed),
        _ => Err(CiError::ApiHttpError),
    }
}

#[allow(clippy::too_many_arguments)]
fn fetch_paginated_collection(
    transport: &dyn GitHubTransport,
    first_url: &str,
    repo_meta: &RepoMeta,
    expected_suffix: &str,
    items_field: &str,
    expected_head_sha: Option<&str>,
    limits: &CiEvidenceLimits,
    aggregate_bytes: &mut usize,
    deadline: Instant,
    raw_digests: &mut Vec<String>,
    request_ids: &mut Vec<String>,
) -> Result<(Vec<Value>, PaginationSummary), CiError> {
    let mut current_url = first_url.to_owned();
    let mut current_page = 1usize;
    let mut expected_total: Option<u64> = None;
    let mut collected = Vec::new();

    loop {
        if current_page > limits.max_pages {
            return Err(CiError::PaginationLimitExceeded);
        }
        let resp = fetch_verified_json(
            transport,
            &current_url,
            limits,
            aggregate_bytes,
            deadline,
            raw_digests,
            request_ids,
        )?;
        let obj = resp.json.as_object().ok_or(CiError::InvalidPayload)?;
        let total_count = obj
            .get("total_count")
            .and_then(Value::as_u64)
            .ok_or(CiError::InvalidPayload)?;
        if total_count as usize > limits.max_total_items {
            return Err(CiError::PaginationLimitExceeded);
        }
        match expected_total {
            None => expected_total = Some(total_count),
            Some(prev) if prev != total_count => return Err(CiError::PaginationError),
            Some(_) => {}
        }

        let items = obj
            .get(items_field)
            .and_then(Value::as_array)
            .ok_or(CiError::InvalidPayload)?;
        let next_link = parse_next_link(resp.link_header.as_deref())?;
        if items.is_empty() && next_link.is_some() {
            return Err(CiError::PaginationError);
        }
        if collected.len().saturating_add(items.len()) > limits.max_total_items {
            return Err(CiError::PaginationLimitExceeded);
        }
        collected.extend(items.iter().cloned());

        if let Some(next_url) = next_link {
            let next_page = current_page + 1;
            if next_page > limits.max_pages {
                return Err(CiError::PaginationLimitExceeded);
            }
            validate_next_page_url_with_page_size(
                &next_url,
                &repo_meta.full_name,
                repo_meta.id,
                expected_suffix,
                next_page,
                expected_head_sha,
                Some(limits.per_page),
            )?;
            current_url = next_url;
            current_page = next_page;
        } else {
            break;
        }
    }

    let declared_total = expected_total.ok_or(CiError::PaginationError)?;
    let observed_item_count = collected.len() as u64;
    if observed_item_count != declared_total {
        return Err(CiError::PaginationError);
    }
    Ok((
        collected,
        PaginationSummary {
            pages_fetched: current_page as u64,
            declared_total_count: declared_total,
            observed_item_count,
            pagination_complete: true,
        },
    ))
}

fn validate_imported_runs_pages(
    pages: &[ImportedRunsPage],
    limits: &CiEvidenceLimits,
) -> Result<(Vec<Value>, PaginationSummary), CiError> {
    if pages.is_empty() {
        return Err(CiError::PaginationError);
    }
    if pages.len() > limits.max_pages {
        return Err(CiError::PaginationLimitExceeded);
    }
    let declared_total = pages[0].total_count;
    if declared_total as usize > limits.max_total_items {
        return Err(CiError::PaginationLimitExceeded);
    }
    let mut collected = Vec::new();
    for (idx, page) in pages.iter().enumerate() {
        if page.page != idx + 1 || page.total_count != declared_total {
            return Err(CiError::PaginationError);
        }
        if page.workflow_runs.is_empty() && idx + 1 < pages.len() {
            return Err(CiError::PaginationError);
        }
        if collected.len().saturating_add(page.workflow_runs.len()) > limits.max_total_items {
            return Err(CiError::PaginationLimitExceeded);
        }
        collected.extend(page.workflow_runs.iter().cloned());
    }
    let observed_item_count = collected.len() as u64;
    if observed_item_count != declared_total {
        return Err(CiError::PaginationError);
    }
    Ok((
        collected,
        PaginationSummary {
            pages_fetched: pages.len() as u64,
            declared_total_count: declared_total,
            observed_item_count,
            pagination_complete: true,
        },
    ))
}

fn validate_imported_jobs_pages(
    pages: &[ImportedJobsPage],
    limits: &CiEvidenceLimits,
) -> Result<(Vec<Value>, PaginationSummary), CiError> {
    if pages.is_empty() {
        return Err(CiError::PaginationError);
    }
    if pages.len() > limits.max_pages {
        return Err(CiError::PaginationLimitExceeded);
    }
    let declared_total = pages[0].total_count;
    if declared_total as usize > limits.max_total_items {
        return Err(CiError::PaginationLimitExceeded);
    }
    let mut collected = Vec::new();
    for (idx, page) in pages.iter().enumerate() {
        if page.page != idx + 1 || page.total_count != declared_total {
            return Err(CiError::PaginationError);
        }
        if page.jobs.is_empty() && idx + 1 < pages.len() {
            return Err(CiError::PaginationError);
        }
        if collected.len().saturating_add(page.jobs.len()) > limits.max_total_items {
            return Err(CiError::PaginationLimitExceeded);
        }
        collected.extend(page.jobs.iter().cloned());
    }
    let observed_item_count = collected.len() as u64;
    if observed_item_count != declared_total {
        return Err(CiError::PaginationError);
    }
    Ok((
        collected,
        PaginationSummary {
            pages_fetched: pages.len() as u64,
            declared_total_count: declared_total,
            observed_item_count,
            pagination_complete: true,
        },
    ))
}

fn parse_repo_meta(value: &Value, request: &CiEvidenceRequest) -> Result<RepoMeta, CiError> {
    let obj = value.as_object().ok_or(CiError::InvalidPayload)?;
    let id = req_positive_u64(obj, "id")?;
    let full_name = req_nonempty_str(obj, "full_name")?.to_owned();
    if parse_owner_repo(&full_name).is_none() {
        return Err(CiError::InvalidPayload);
    }
    let private = obj
        .get("private")
        .and_then(Value::as_bool)
        .ok_or(CiError::InvalidPayload)?;
    if let Some(vis) = obj.get("visibility") {
        let vis_str = vis.as_str().ok_or(CiError::InvalidPayload)?;
        let expected_private = vis_str != "public";
        if expected_private != private {
            return Err(CiError::InvalidPayload);
        }
    }

    if !full_name.eq_ignore_ascii_case(&request.repository) {
        return Err(CiError::RepositoryMismatch);
    }
    if let Some(expected_id) = request.expected_repo_id {
        if id != expected_id {
            return Err(CiError::RepositoryMismatch);
        }
    }
    if private && !request.allow_private {
        return Err(CiError::PrivateAccessDenied);
    }

    Ok(RepoMeta {
        id,
        full_name,
        private,
    })
}

fn parse_run_record(value: &Value) -> Result<RunRecord, CiError> {
    let obj = value.as_object().ok_or(CiError::InvalidPayload)?;
    let id = req_positive_u64(obj, "id")?;
    let name = req_nonempty_str(obj, "name")?.to_owned();
    if !is_valid_name(&name) {
        return Err(CiError::InvalidPayload);
    }
    let workflow_id = req_positive_u64(obj, "workflow_id")?;
    let path = req_nonempty_str(obj, "path")?.to_owned();
    let head_sha = req_nonempty_str(obj, "head_sha")?.to_owned();
    if !is_valid_github_sha1(&head_sha) {
        return Err(CiError::InvalidPayload);
    }
    let run_number = req_positive_u64(obj, "run_number")?;
    let run_attempt = req_positive_u64(obj, "run_attempt")?;
    let event = req_nonempty_str(obj, "event")?.to_owned();
    if !is_valid_name(&event) {
        return Err(CiError::InvalidPayload);
    }
    let status = req_nonempty_str(obj, "status")?.to_owned();
    let conclusion = opt_nullable_str(obj, "conclusion")?;
    let url = req_nonempty_str(obj, "url")?.to_owned();
    let html_url = req_nonempty_str(obj, "html_url")?.to_owned();

    let repo_obj = obj
        .get("repository")
        .and_then(Value::as_object)
        .ok_or(CiError::InvalidPayload)?;
    let repository_id = req_positive_u64(repo_obj, "id")?;
    let repository_full_name = req_nonempty_str(repo_obj, "full_name")?.to_owned();
    if parse_owner_repo(&repository_full_name).is_none() {
        return Err(CiError::InvalidPayload);
    }

    let head_repository_id = match obj.get("head_repository") {
        None | Some(Value::Null) => None,
        Some(Value::Object(head_repo_obj)) => Some(req_positive_u64(head_repo_obj, "id")?),
        Some(_) => return Err(CiError::InvalidPayload),
    };

    Ok(RunRecord {
        id,
        name,
        workflow_id,
        path,
        head_sha,
        run_number,
        run_attempt,
        event,
        status,
        conclusion,
        repository_id,
        repository_full_name,
        head_repository_id,
        url,
        html_url,
    })
}

fn parse_all_runs(
    values: &[Value],
    repo_meta: &RepoMeta,
    expected_commit: &str,
) -> Result<Vec<RunRecord>, CiError> {
    let mut seen_ids = BTreeSet::new();
    let mut runs = Vec::with_capacity(values.len());
    for val in values {
        let run = parse_run_record(val)?;
        if !seen_ids.insert(run.id) {
            return Err(CiError::DuplicateEvidence);
        }
        if run.repository_id != repo_meta.id
            || !run
                .repository_full_name
                .eq_ignore_ascii_case(&repo_meta.full_name)
        {
            return Err(CiError::RepositoryMismatch);
        }
        if run.head_sha != expected_commit {
            return Err(CiError::CommitMismatch);
        }
        runs.push(run);
    }
    Ok(runs)
}

fn normalized_workflow_path_and_ref<'a>(
    raw_path: &'a str,
    expected_commit: &str,
) -> Result<(&'a str, Option<&'a str>), CiError> {
    let (bare, ref_opt) = parse_github_workflow_path(raw_path).ok_or(CiError::WorkflowMismatch)?;
    if let Some(ref_part) = ref_opt {
        if ref_part.len() == 40
            && ref_part.bytes().all(|b| b.is_ascii_hexdigit())
            && ref_part != expected_commit
        {
            return Err(CiError::CommitMismatch);
        }
    }
    Ok((bare, ref_opt))
}

fn select_target_run<'a>(
    runs: &'a [RunRecord],
    request: &CiEvidenceRequest,
) -> Result<(&'a RunRecord, u64), CiError> {
    let mut matching: Vec<&RunRecord> = Vec::new();
    for r in runs {
        let bare = r
            .path
            .split_once('@')
            .map_or(r.path.as_str(), |(bare, _)| bare);
        if bare == request.workflow_path
            && request
                .expected_workflow_id
                .is_none_or(|wf| r.workflow_id == wf)
        {
            // Unpinned discovery validates every matching candidate so
            // malformed qualifiers cannot hide ambiguity. A run-ID pin
            // disambiguates the selection: validate only that run's qualifier,
            // but retain all matching siblings in the evidence count.
            if request.expected_run_id.is_none_or(|id| r.id == id) {
                normalized_workflow_path_and_ref(&r.path, &request.commit_sha)?;
            }
            matching.push(r);
        }
    }

    if matching.is_empty() {
        return Err(CiError::NoMatchingRun);
    }

    let matching_count = matching.len() as u64;
    if let Some(expected_run_id) = request.expected_run_id {
        let found = matching.into_iter().find(|r| r.id == expected_run_id);
        match found {
            Some(run) => Ok((run, matching_count)),
            None => Err(CiError::RunIdMismatch),
        }
    } else if matching.len() == 1 {
        Ok((matching[0], 1))
    } else {
        Err(CiError::AmbiguousRuns)
    }
}

fn validate_run_binding(
    run: &RunRecord,
    repo_meta: &RepoMeta,
    request: &CiEvidenceRequest,
    expected_run_id: u64,
) -> Result<(), CiError> {
    if run.id != expected_run_id {
        return Err(CiError::RunIdMismatch);
    }
    if run.repository_id != repo_meta.id
        || !run
            .repository_full_name
            .eq_ignore_ascii_case(&repo_meta.full_name)
        || run.head_repository_id != Some(repo_meta.id)
    {
        return Err(CiError::RepositoryMismatch);
    }
    if run.head_sha != request.commit_sha {
        return Err(CiError::CommitMismatch);
    }
    let (canonical_path, _) = normalized_workflow_path_and_ref(&run.path, &request.commit_sha)?;
    if canonical_path != request.workflow_path {
        return Err(CiError::WorkflowMismatch);
    }
    if let Some(wf_id) = request.expected_workflow_id {
        if run.workflow_id != wf_id {
            return Err(CiError::WorkflowMismatch);
        }
    }
    let expected_api_url = format!(
        "{GITHUB_API_ORIGIN}/repos/{}/actions/runs/{}",
        repo_meta.full_name, expected_run_id
    );
    let expected_api_url_by_id = format!(
        "{GITHUB_API_ORIGIN}/repositories/{}/actions/runs/{}",
        repo_meta.id, expected_run_id
    );
    if !run.url.eq_ignore_ascii_case(&expected_api_url) && run.url != expected_api_url_by_id {
        return Err(CiError::RepositoryMismatch);
    }
    let expected_html_prefix = format!(
        "https://github.com/{}/actions/runs/{}",
        repo_meta.full_name, expected_run_id
    );
    let expected_attempt_html = format!("{expected_html_prefix}/attempts/{}", run.run_attempt);
    if !run.html_url.eq_ignore_ascii_case(&expected_html_prefix)
        && !run.html_url.eq_ignore_ascii_case(&expected_attempt_html)
    {
        return Err(CiError::RepositoryMismatch);
    }
    Ok(())
}

/// All descriptions of the selected run must agree on their bare workflow
/// and every present ref. Omitting a ref does not clear a prior assertion.
fn validate_matching_workflow_paths(paths: &[&str], expected_commit: &str) -> Result<(), CiError> {
    let mut known_bare: Option<&str> = None;
    let mut known_ref: Option<&str> = None;
    for raw in paths {
        let (bare, qualified_ref) = normalized_workflow_path_and_ref(raw, expected_commit)?;
        if known_bare.is_some_and(|previous| previous != bare) {
            return Err(CiError::WorkflowMismatch);
        }
        known_bare = Some(bare);
        if let Some(qualified_ref) = qualified_ref {
            if known_ref.is_some_and(|previous| previous != qualified_ref) {
                return Err(CiError::WorkflowMismatch);
            }
            known_ref = Some(qualified_ref);
        }
    }
    Ok(())
}

fn validate_attempt_consistency(
    listed_run: &RunRecord,
    latest_run: &RunRecord,
    attempt_run: &RunRecord,
    repo_meta: &RepoMeta,
    request: &CiEvidenceRequest,
    target_attempt: u64,
) -> Result<(), CiError> {
    validate_run_binding(attempt_run, repo_meta, request, latest_run.id)?;
    validate_matching_workflow_paths(
        &[&listed_run.path, &latest_run.path, &attempt_run.path],
        &request.commit_sha,
    )?;
    if attempt_run.event != latest_run.event {
        return Err(CiError::RunIdMismatch);
    }
    if attempt_run.run_attempt != target_attempt
        || attempt_run.run_attempt != latest_run.run_attempt
        || attempt_run.workflow_id != latest_run.workflow_id
        || attempt_run.run_number != latest_run.run_number
    {
        return Err(CiError::AttemptMismatch);
    }
    // Reject contradictory run vs attempt status/conclusion before admitting evidence.
    verify_completed_success(&latest_run.status, latest_run.conclusion.as_deref())?;
    verify_completed_success(&attempt_run.status, attempt_run.conclusion.as_deref())?;
    if latest_run.status != attempt_run.status || latest_run.conclusion != attempt_run.conclusion {
        return Err(CiError::InvalidPayload);
    }
    Ok(())
}

fn validate_post_jobs_latest_run(
    listed_run: &RunRecord,
    initial_latest_run: &RunRecord,
    attempt_run: &RunRecord,
    post_jobs_run: &RunRecord,
    repo_meta: &RepoMeta,
    request: &CiEvidenceRequest,
    target_attempt: u64,
) -> Result<(), CiError> {
    validate_run_binding(post_jobs_run, repo_meta, request, initial_latest_run.id)?;
    validate_matching_workflow_paths(
        &[
            &listed_run.path,
            &initial_latest_run.path,
            &attempt_run.path,
            &post_jobs_run.path,
        ],
        &request.commit_sha,
    )?;
    if post_jobs_run.event != initial_latest_run.event {
        return Err(CiError::RunIdMismatch);
    }
    if post_jobs_run.run_attempt != target_attempt
        || post_jobs_run.run_attempt != initial_latest_run.run_attempt
        || post_jobs_run.workflow_id != initial_latest_run.workflow_id
        || post_jobs_run.run_number != initial_latest_run.run_number
    {
        return Err(CiError::AttemptMismatch);
    }
    verify_completed_success(&post_jobs_run.status, post_jobs_run.conclusion.as_deref())?;
    if post_jobs_run.status != attempt_run.status
        || post_jobs_run.conclusion != attempt_run.conclusion
    {
        return Err(CiError::InvalidPayload);
    }
    Ok(())
}

fn parse_all_jobs(
    values: &[Value],
    repo_meta: &RepoMeta,
    expected_run_id: u64,
    expected_attempt: u64,
    expected_commit: &str,
) -> Result<Vec<JobRecord>, CiError> {
    let mut seen_ids = BTreeSet::new();
    let mut jobs = Vec::with_capacity(values.len());
    let expected_run_url = format!(
        "{GITHUB_API_ORIGIN}/repos/{}/actions/runs/{expected_run_id}",
        repo_meta.full_name
    );
    let expected_run_url_by_id = format!(
        "{GITHUB_API_ORIGIN}/repositories/{}/actions/runs/{expected_run_id}",
        repo_meta.id
    );

    for val in values {
        let obj = val.as_object().ok_or(CiError::InvalidPayload)?;
        let id = req_positive_u64(obj, "id")?;
        if !seen_ids.insert(id) {
            return Err(CiError::DuplicateEvidence);
        }
        let name = req_nonempty_str(obj, "name")?.to_owned();
        if !is_valid_name(&name) {
            return Err(CiError::InvalidPayload);
        }
        let run_id = req_positive_u64(obj, "run_id")?;
        if run_id != expected_run_id {
            return Err(CiError::RunIdMismatch);
        }
        let run_attempt = req_positive_u64(obj, "run_attempt")?;
        if run_attempt != expected_attempt {
            return Err(CiError::AttemptMismatch);
        }
        let head_sha = req_nonempty_str(obj, "head_sha")?.to_owned();
        if !is_valid_github_sha1(&head_sha) {
            return Err(CiError::InvalidPayload);
        }
        if head_sha != expected_commit {
            return Err(CiError::CommitMismatch);
        }
        let status = req_nonempty_str(obj, "status")?.to_owned();
        let conclusion = opt_nullable_str(obj, "conclusion")?;
        let run_url = req_nonempty_str(obj, "run_url")?.to_owned();
        if !run_url.eq_ignore_ascii_case(&expected_run_url) && run_url != expected_run_url_by_id {
            return Err(CiError::RepositoryMismatch);
        }

        let steps_arr = obj
            .get("steps")
            .and_then(Value::as_array)
            .ok_or(CiError::InvalidPayload)?;
        let mut seen_step_numbers = BTreeSet::new();
        let mut steps = Vec::with_capacity(steps_arr.len());
        for s_val in steps_arr {
            let s_obj = s_val.as_object().ok_or(CiError::InvalidPayload)?;
            let number = req_positive_u64(s_obj, "number")?;
            if !seen_step_numbers.insert(number) {
                return Err(CiError::DuplicateEvidence);
            }
            let s_name = req_nonempty_str(s_obj, "name")?.to_owned();
            if !is_valid_name(&s_name) {
                return Err(CiError::InvalidPayload);
            }
            let s_status = req_nonempty_str(s_obj, "status")?.to_owned();
            let s_conclusion = opt_nullable_str(s_obj, "conclusion")?;
            steps.push(StepRecord {
                number,
                name: s_name,
                status: s_status,
                conclusion: s_conclusion,
            });
        }
        jobs.push(JobRecord {
            id,
            name,
            run_id,
            run_attempt,
            head_sha,
            status,
            conclusion,
            run_url,
            steps,
        });
    }
    Ok(jobs)
}

fn verify_run_and_jobs(
    run: &RunRecord,
    jobs: &[JobRecord],
    request: &CiEvidenceRequest,
) -> Result<(Vec<ObservedJobEvidence>, u64), CiError> {
    // 1. Run-level status & conclusion must be completed + success.
    verify_completed_success(&run.status, run.conclusion.as_deref())?;

    if jobs.is_empty() {
        return Err(CiError::AdverseOutcome(AdverseReason::MissingRequiredJob));
    }

    // 2. Every job in the attempt must be completed and free of adverse conclusions
    //    (catches manipulated payloads claiming run success while hiding a failed/pending/cancelled job).
    let required_job_set: BTreeSet<&str> =
        request.required_jobs.iter().map(String::as_str).collect();
    let mut skipped_non_required_jobs = 0u64;
    let mut jobs_by_name: BTreeMap<&str, Vec<&JobRecord>> = BTreeMap::new();

    for job in jobs {
        // Confirm run_url stayed bound (already validated in parse_all_jobs).
        debug_assert!(!job.run_url.is_empty());
        if required_job_set.contains(job.name.as_str()) {
            verify_completed_success(&job.status, job.conclusion.as_deref())?;
        } else {
            // Non-required job: still fail closed if pending or failed/cancelled/timed_out/etc.
            check_status_completed(&job.status)?;
            match job.conclusion.as_deref() {
                Some(SUCCESS_CONCLUSION) => {}
                Some("skipped") => skipped_non_required_jobs += 1,
                other => return Err(classify_non_success_conclusion(other)),
            }
        }
        jobs_by_name.entry(job.name.as_str()).or_default().push(job);
    }

    // 3. Verify every required job exists EXACTLY ONCE and every required step exists EXACTLY ONCE
    //    with status=completed and conclusion=success.
    let mut required_steps_by_job: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for spec in &request.required_steps {
        required_steps_by_job
            .entry(spec.job_name.as_str())
            .or_default()
            .push(spec.step_name.as_str());
    }

    let mut verified_jobs = Vec::with_capacity(request.required_jobs.len());
    for req_job_name in &request.required_jobs {
        let Some(matched) = jobs_by_name.get(req_job_name.as_str()) else {
            return Err(CiError::AdverseOutcome(AdverseReason::MissingRequiredJob));
        };
        if matched.len() != 1 {
            return Err(CiError::DuplicateEvidence);
        }
        let job = matched[0];
        let mut verified_steps = Vec::new();
        if let Some(req_steps) = required_steps_by_job.get(req_job_name.as_str()) {
            for req_step_name in req_steps {
                let matching_steps: Vec<&StepRecord> = job
                    .steps
                    .iter()
                    .filter(|s| s.name == *req_step_name)
                    .collect();
                if matching_steps.is_empty() {
                    return Err(CiError::AdverseOutcome(AdverseReason::MissingRequiredStep));
                }
                if matching_steps.len() != 1 {
                    return Err(CiError::DuplicateEvidence);
                }
                let step = matching_steps[0];
                verify_completed_success(&step.status, step.conclusion.as_deref())?;
                verified_steps.push(ObservedStepEvidence {
                    number: step.number,
                    name: step.name.clone(),
                    status: step.status.clone(),
                    conclusion: step
                        .conclusion
                        .clone()
                        .ok_or(CiError::PendingOrIncomplete)?,
                });
            }
        }
        verified_jobs.push(ObservedJobEvidence {
            job_id: job.id,
            name: job.name.clone(),
            run_id: job.run_id,
            run_attempt: job.run_attempt,
            head_sha: job.head_sha.clone(),
            status: job.status.clone(),
            conclusion: job.conclusion.clone().ok_or(CiError::PendingOrIncomplete)?,
            verified_required_steps: verified_steps,
        });
    }

    Ok((verified_jobs, skipped_non_required_jobs))
}

fn check_status_completed(status: &str) -> Result<(), CiError> {
    match status {
        COMPLETED_STATUS => Ok(()),
        "queued" | "in_progress" | "waiting" | "requested" | "pending" => {
            Err(CiError::PendingOrIncomplete)
        }
        _ => Err(CiError::InvalidPayload),
    }
}

fn verify_completed_success(status: &str, conclusion: Option<&str>) -> Result<(), CiError> {
    check_status_completed(status)?;
    match conclusion {
        Some(SUCCESS_CONCLUSION) => Ok(()),
        other => Err(classify_non_success_conclusion(other)),
    }
}

fn classify_non_success_conclusion(conclusion: Option<&str>) -> CiError {
    match conclusion {
        None => CiError::PendingOrIncomplete,
        Some("failure") => CiError::AdverseOutcome(AdverseReason::Failed),
        Some("cancelled") => CiError::AdverseOutcome(AdverseReason::Cancelled),
        Some("skipped") => CiError::AdverseOutcome(AdverseReason::Skipped),
        Some("timed_out") => CiError::AdverseOutcome(AdverseReason::TimedOut),
        Some("action_required") => CiError::AdverseOutcome(AdverseReason::ActionRequired),
        Some("neutral") => CiError::AdverseOutcome(AdverseReason::Neutral),
        Some("stale") => CiError::AdverseOutcome(AdverseReason::Stale),
        Some("startup_failure") => CiError::AdverseOutcome(AdverseReason::StartupFailure),
        Some(_) => CiError::AdverseOutcome(AdverseReason::UnsupportedConclusion),
    }
}

fn req_positive_u64(obj: &serde_json::Map<String, Value>, key: &str) -> Result<u64, CiError> {
    obj.get(key)
        .and_then(Value::as_u64)
        .filter(|&v| v > 0)
        .ok_or(CiError::InvalidPayload)
}

fn req_nonempty_str<'a>(
    obj: &'a serde_json::Map<String, Value>,
    key: &str,
) -> Result<&'a str, CiError> {
    obj.get(key)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .ok_or(CiError::InvalidPayload)
}

fn opt_nullable_str(
    obj: &serde_json::Map<String, Value>,
    key: &str,
) -> Result<Option<String>, CiError> {
    match obj.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if !s.is_empty() => Ok(Some(s.clone())),
        _ => Err(CiError::InvalidPayload),
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn canonical_value_sha256(val: &Value) -> Result<String, CiError> {
    let bytes =
        aivogt_assurance_core::canonical::to_jcs_bytes(val).map_err(|_| CiError::InvalidPayload)?;
    Ok(sha256_hex(&bytes))
}
