use aivogt_ci_github::{
    import_github_ci_bundle, observe_github_ci,
    pagination::{parse_next_link, validate_next_page_url},
    transport::{is_safe_bearer_token, is_valid_env_var_name, parse_http_response},
    verify_ci_evidence_str, AdverseReason, ApiObservationProof, AuthMode, CiError,
    CiEvidenceLimits, CiEvidenceRecord, CiEvidenceRequest, CiEvidenceStatus, CurlTransport,
    EvidenceAuthority, EvidenceOrigin, GitHubTransport, HttpResponse, RequiredStepSpec,
    TransportTrust, GITHUB_API_ORIGIN, GITHUB_API_VERSION,
};
use serde_json::{json, Value};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;
use std::time::Instant;

const REPO_NAME: &str = "itswork-app/aivogt-assurance-core";
const REPO_ID: u64 = 1_519_774_536;
const SHA: &str = "b3d774ce0869f7b9741dc798c8962f58aa439fe5";
const OTHER_SHA: &str = "3398b5bff6738fa914efcaefa215ed1fb58a163f";
const WORKFLOW_PATH: &str = ".github/workflows/ci.yml";
const WORKFLOW_ID: u64 = 475_935_315;
const RUN_ID: u64 = 53_282_799_416;

struct MockTransport {
    responses: Mutex<BTreeMap<String, Result<HttpResponse, CiError>>>,
    auth_mode: AuthMode,
    secret: Option<String>,
}

impl MockTransport {
    fn new(map: BTreeMap<String, Result<HttpResponse, CiError>>) -> Self {
        Self {
            responses: Mutex::new(map),
            auth_mode: AuthMode::UnauthenticatedPublicApi,
            secret: None,
        }
    }

    fn with_secret(mut self, secret: &str) -> Self {
        self.auth_mode = AuthMode::AuthorizedTokenEnvRedacted;
        self.secret = Some(secret.to_owned());
        self
    }
}

impl GitHubTransport for MockTransport {
    fn get(
        &self,
        url: &str,
        max_bytes: usize,
        _deadline: Instant,
    ) -> Result<HttpResponse, CiError> {
        let guard = self.responses.lock().unwrap();
        let entry = guard.get(url).cloned().ok_or(CiError::ApiNotFound)?;
        let resp = entry?;
        if resp.body.len() > max_bytes {
            return Err(CiError::ResponseLimitExceeded);
        }
        Ok(resp)
    }

    fn auth_mode(&self) -> AuthMode {
        self.auth_mode
    }

    fn secret_token(&self) -> Option<&str> {
        self.secret.as_deref()
    }
}

fn json_ok(body: &Value, link: Option<&str>, req_id: &str) -> Result<HttpResponse, CiError> {
    let mut headers = BTreeMap::new();
    headers.insert(
        "content-type".into(),
        "application/json; charset=utf-8".into(),
    );
    headers.insert(
        "x-github-api-version-selected".into(),
        GITHUB_API_VERSION.into(),
    );
    headers.insert("x-github-request-id".into(), req_id.into());
    if let Some(l) = link {
        headers.insert("link".into(), l.into());
    }
    Ok(HttpResponse {
        status: 200,
        headers,
        body: serde_json::to_vec(body).unwrap(),
    })
}

fn base_request() -> CiEvidenceRequest {
    CiEvidenceRequest {
        repository: REPO_NAME.into(),
        expected_repo_id: Some(REPO_ID),
        commit_sha: SHA.into(),
        workflow_path: WORKFLOW_PATH.into(),
        expected_workflow_id: Some(WORKFLOW_ID),
        expected_run_id: Some(RUN_ID),
        expected_attempt: Some(1),
        required_jobs: vec!["oss-foundation".into(), "core-candidate".into()],
        required_steps: vec![
            RequiredStepSpec {
                job_name: "oss-foundation".into(),
                step_name: "Verify public foundation files".into(),
            },
            RequiredStepSpec {
                job_name: "core-candidate".into(),
                step_name: "Verify pinned toolchain and locked workspace".into(),
            },
        ],
        allow_private: false,
    }
}

fn repo_json(id: u64, full_name: &str, private: bool) -> Value {
    json!({
        "id": id,
        "full_name": full_name,
        "private": private,
        "visibility": if private { "private" } else { "public" }
    })
}

#[allow(clippy::too_many_arguments)]
fn run_json(
    id: u64,
    repo_id: u64,
    full_name: &str,
    head_repo_id: u64,
    sha: &str,
    workflow_id: u64,
    path: &str,
    attempt: u64,
    status: &str,
    conclusion: Option<&str>,
) -> Value {
    json!({
        "id": id,
        "name": "CI",
        "workflow_id": workflow_id,
        "path": path,
        "head_sha": sha,
        "run_number": 18,
        "run_attempt": attempt,
        "event": "push",
        "status": status,
        "conclusion": conclusion,
        "url": format!("{GITHUB_API_ORIGIN}/repos/{full_name}/actions/runs/{id}"),
        "html_url": format!("https://github.com/{full_name}/actions/runs/{id}"),
        "repository": { "id": repo_id, "full_name": full_name },
        "head_repository": { "id": head_repo_id, "full_name": full_name }
    })
}

#[allow(clippy::too_many_arguments)]
fn job_json(
    id: u64,
    name: &str,
    full_name: &str,
    run_id: u64,
    attempt: u64,
    sha: &str,
    status: &str,
    conclusion: Option<&str>,
    steps: Value,
) -> Value {
    json!({
        "id": id,
        "name": name,
        "run_id": run_id,
        "run_attempt": attempt,
        "head_sha": sha,
        "status": status,
        "conclusion": conclusion,
        "run_url": format!("{GITHUB_API_ORIGIN}/repos/{full_name}/actions/runs/{run_id}"),
        "steps": steps
    })
}

fn default_jobs_vec() -> Vec<Value> {
    vec![
        job_json(
            165_009_150_260,
            "oss-foundation",
            REPO_NAME,
            RUN_ID,
            1,
            SHA,
            "completed",
            Some("success"),
            json!([
                {"number": 1, "name": "Set up job", "status": "completed", "conclusion": "success"},
                {"number": 3, "name": "Verify public foundation files", "status": "completed", "conclusion": "success"}
            ]),
        ),
        job_json(
            165_009_150_612,
            "core-candidate",
            REPO_NAME,
            RUN_ID,
            1,
            SHA,
            "completed",
            Some("success"),
            json!([
                {"number": 1, "name": "Set up job", "status": "completed", "conclusion": "success"},
                {"number": 4, "name": "Verify pinned toolchain and locked workspace", "status": "completed", "conclusion": "success"}
            ]),
        ),
    ]
}

fn happy_transport_map() -> BTreeMap<String, Result<HttpResponse, CiError>> {
    let run = run_json(
        RUN_ID,
        REPO_ID,
        REPO_NAME,
        REPO_ID,
        SHA,
        WORKFLOW_ID,
        WORKFLOW_PATH,
        1,
        "completed",
        Some("success"),
    );
    let mut m = BTreeMap::new();
    m.insert(
        format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}"),
        json_ok(&repo_json(REPO_ID, REPO_NAME, false), None, "REQ-1"),
    );
    m.insert(
        format!(
            "{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs?head_sha={SHA}&per_page=100&page=1"
        ),
        json_ok(
            &json!({"total_count": 1, "workflow_runs": [run.clone()]}),
            None,
            "REQ-2",
        ),
    );
    m.insert(
        format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs/{RUN_ID}"),
        json_ok(&run, None, "REQ-3"),
    );
    m.insert(
        format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs/{RUN_ID}/attempts/1"),
        json_ok(&run, None, "REQ-4"),
    );
    m.insert(
        format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs/{RUN_ID}/attempts/1/jobs?per_page=100&page=1"),
        json_ok(&json!({"total_count": 2, "jobs": default_jobs_vec()}), None, "REQ-5"),
    );
    m
}

fn happy_bundle_json() -> Value {
    let run = run_json(
        RUN_ID,
        REPO_ID,
        REPO_NAME,
        REPO_ID,
        SHA,
        WORKFLOW_ID,
        WORKFLOW_PATH,
        1,
        "completed",
        Some("success"),
    );
    json!({
        "bundle_version": "0.2.0",
        "source_declaration": "unauthenticated-exported-github-api-json",
        "repository_response": repo_json(REPO_ID, REPO_NAME, false),
        "runs_pages": [{"page": 1, "total_count": 1, "workflow_runs": [run.clone()]}],
        "run_response": run.clone(),
        "attempt_response": run,
        "jobs_pages": [{"page": 1, "total_count": 2, "jobs": default_jobs_vec()}]
    })
}

#[test]
fn multi_page_live_observation_and_unauthenticated_import_distinction() {
    let run_other_wf = run_json(
        RUN_ID + 1,
        REPO_ID,
        REPO_NAME,
        REPO_ID,
        SHA,
        WORKFLOW_ID + 1,
        ".github/workflows/other.yml",
        1,
        "completed",
        Some("success"),
    );
    let run_target = run_json(
        RUN_ID,
        REPO_ID,
        REPO_NAME,
        REPO_ID,
        SHA,
        WORKFLOW_ID,
        WORKFLOW_PATH,
        1,
        "completed",
        Some("success"),
    );
    let jobs = default_jobs_vec();
    let skipped_optional_job = job_json(
        165_009_150_999,
        "optional-nightly",
        REPO_NAME,
        RUN_ID,
        1,
        SHA,
        "completed",
        Some("skipped"),
        json!([]),
    );

    let runs_page2_url = format!(
        "{GITHUB_API_ORIGIN}/repositories/{REPO_ID}/actions/runs?head_sha={SHA}&per_page=100&page=2"
    );
    let jobs_page2_url = format!(
        "{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs/{RUN_ID}/attempts/1/jobs?per_page=100&page=2"
    );

    let mut m = BTreeMap::new();
    m.insert(
        format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}"),
        json_ok(&repo_json(REPO_ID, REPO_NAME, false), None, "REQ-1"),
    );
    m.insert(
        format!(
            "{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs?head_sha={SHA}&per_page=100&page=1"
        ),
        json_ok(
            &json!({"total_count": 2, "workflow_runs": [run_other_wf.clone()]}),
            Some(&format!(
                "<{runs_page2_url}>; rel=\"next\", <{runs_page2_url}>; rel=\"last\""
            )),
            "REQ-2A",
        ),
    );
    m.insert(
        runs_page2_url,
        json_ok(
            &json!({"total_count": 2, "workflow_runs": [run_target.clone()]}),
            None,
            "REQ-2B",
        ),
    );
    m.insert(
        format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs/{RUN_ID}"),
        json_ok(&run_target, None, "REQ-3"),
    );
    m.insert(
        format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs/{RUN_ID}/attempts/1"),
        json_ok(&run_target, None, "REQ-4"),
    );
    m.insert(
        format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs/{RUN_ID}/attempts/1/jobs?per_page=100&page=1"),
        json_ok(
            &json!({"total_count": 3, "jobs": [jobs[0].clone()]}),
            Some(&format!("<{jobs_page2_url}>; rel=\"next\"")),
            "REQ-5A",
        ),
    );
    m.insert(
        jobs_page2_url,
        json_ok(
            &json!({"total_count": 3, "jobs": [jobs[1].clone(), skipped_optional_job.clone()]}),
            None,
            "REQ-5B",
        ),
    );

    let live = observe_github_ci(
        &MockTransport::new(m),
        &base_request(),
        &CiEvidenceLimits::default(),
    )
    .unwrap();
    assert_eq!(
        live.evidence_origin,
        EvidenceOrigin::GithubApiLiveObservation
    );
    assert_eq!(
        live.transport_trust,
        TransportTrust::DirectHttpsOfficialGithubApi
    );
    assert_eq!(live.status, CiEvidenceStatus::ObservedCiPass);
    assert_eq!(
        live.api_observation_proof,
        ApiObservationProof::ObservedFromGithubApi
    );
    assert_eq!(live.authority, EvidenceAuthority::CiObservationOnly);
    assert_eq!(live.core_verdict_impact, "NONE");
    assert_eq!(live.software_correctness_claim, "NONE");
    assert_eq!(live.runs_pagination.pages_fetched, 2);
    assert_eq!(live.runs_pagination.observed_item_count, 2);
    assert_eq!(live.jobs_pagination.pages_fetched, 2);
    assert_eq!(live.jobs_pagination.observed_item_count, 3);
    assert_eq!(live.skipped_non_required_jobs, 1);
    assert!(live.imported_bundle_sha256.is_none());
    let live_str = serde_json::to_string(&live).unwrap();
    let v_live = verify_ci_evidence_str(&live_str).unwrap();
    assert_eq!(v_live.origin, EvidenceOrigin::GithubApiLiveObservation);
    assert_eq!(v_live.status, CiEvidenceStatus::ObservedCiPass);

    // Same data as unauthenticated imported JSON MUST stay UNVERIFIED.
    let bundle = json!({
        "bundle_version": "0.2.0",
        "source_declaration": "unauthenticated-exported-github-api-json",
        "repository_response": repo_json(REPO_ID, REPO_NAME, false),
        "runs_pages": [
            {"page": 1, "total_count": 2, "workflow_runs": [run_other_wf]},
            {"page": 2, "total_count": 2, "workflow_runs": [run_target.clone()]}
        ],
        "run_response": run_target.clone(),
        "attempt_response": run_target,
        "jobs_pages": [
            {"page": 1, "total_count": 3, "jobs": [jobs[0].clone()]},
            {"page": 2, "total_count": 3, "jobs": [jobs[1].clone(), skipped_optional_job]}
        ]
    });
    let imported = import_github_ci_bundle(
        &bundle.to_string(),
        &base_request(),
        &CiEvidenceLimits::default(),
    )
    .unwrap();
    assert_eq!(
        imported.evidence_origin,
        EvidenceOrigin::ImportedUnauthenticatedJson
    );
    assert_eq!(
        imported.transport_trust,
        TransportTrust::UnauthenticatedLocalJson
    );
    assert_eq!(imported.status, CiEvidenceStatus::Unverified);
    assert_eq!(
        imported.api_observation_proof,
        ApiObservationProof::Unverified
    );
    assert_eq!(
        imported.authority,
        EvidenceAuthority::UnauthenticatedImportOnly
    );
    assert_eq!(imported.auth_mode, AuthMode::NoneLocalImport);
    assert!(imported.imported_bundle_sha256.is_some());
    assert!(imported.api_request_ids.is_empty());
    let imported_str = serde_json::to_string(&imported).unwrap();
    let v_imp = verify_ci_evidence_str(&imported_str).unwrap();
    assert_eq!(v_imp.origin, EvidenceOrigin::ImportedUnauthenticatedJson);
    assert_eq!(v_imp.status, CiEvidenceStatus::Unverified);
}

#[test]
fn rejects_stale_or_wrong_sha() {
    // 1. No runs for requested SHA.
    let mut m = happy_transport_map();
    m.insert(
        format!(
            "{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs?head_sha={SHA}&per_page=100&page=1"
        ),
        json_ok(
            &json!({"total_count": 0, "workflow_runs": []}),
            None,
            "REQ-2",
        ),
    );
    assert_eq!(
        observe_github_ci(
            &MockTransport::new(m),
            &base_request(),
            &CiEvidenceLimits::default()
        ),
        Err(CiError::NoMatchingRun)
    );

    // 2. Runs list contains older SHA.
    let mut m = happy_transport_map();
    let stale_run = run_json(
        RUN_ID,
        REPO_ID,
        REPO_NAME,
        REPO_ID,
        OTHER_SHA,
        WORKFLOW_ID,
        WORKFLOW_PATH,
        1,
        "completed",
        Some("success"),
    );
    m.insert(
        format!(
            "{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs?head_sha={SHA}&per_page=100&page=1"
        ),
        json_ok(
            &json!({"total_count": 1, "workflow_runs": [stale_run]}),
            None,
            "REQ-2",
        ),
    );
    assert_eq!(
        observe_github_ci(
            &MockTransport::new(m),
            &base_request(),
            &CiEvidenceLimits::default()
        ),
        Err(CiError::CommitMismatch)
    );

    // 3. Job carries stale SHA while run claims current SHA.
    let mut m = happy_transport_map();
    let mut jobs = default_jobs_vec();
    jobs[0]["head_sha"] = json!(OTHER_SHA);
    m.insert(
        format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs/{RUN_ID}/attempts/1/jobs?per_page=100&page=1"),
        json_ok(&json!({"total_count": 2, "jobs": jobs}), None, "REQ-5"),
    );
    assert_eq!(
        observe_github_ci(
            &MockTransport::new(m),
            &base_request(),
            &CiEvidenceLimits::default()
        ),
        Err(CiError::CommitMismatch)
    );
}

#[test]
fn rejects_different_repository_and_fork_spoofing() {
    // 1. Expected repo ID mismatch.
    let mut req = base_request();
    req.expected_repo_id = Some(9_999_999);
    assert_eq!(
        observe_github_ci(
            &MockTransport::new(happy_transport_map()),
            &req,
            &CiEvidenceLimits::default()
        ),
        Err(CiError::RepositoryMismatch)
    );

    // 2. Run belongs to different repository ID.
    let mut m = happy_transport_map();
    let foreign_run = run_json(
        RUN_ID,
        777,
        "attacker/other-repo",
        777,
        SHA,
        WORKFLOW_ID,
        WORKFLOW_PATH,
        1,
        "completed",
        Some("success"),
    );
    m.insert(
        format!(
            "{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs?head_sha={SHA}&per_page=100&page=1"
        ),
        json_ok(
            &json!({"total_count": 1, "workflow_runs": [foreign_run]}),
            None,
            "REQ-2",
        ),
    );
    assert_eq!(
        observe_github_ci(
            &MockTransport::new(m),
            &base_request(),
            &CiEvidenceLimits::default()
        ),
        Err(CiError::RepositoryMismatch)
    );

    // 3. Fork head_repository ID differs from target repo ID.
    let mut m = happy_transport_map();
    let fork_run = run_json(
        RUN_ID,
        REPO_ID,
        REPO_NAME,
        888_888,
        SHA,
        WORKFLOW_ID,
        WORKFLOW_PATH,
        1,
        "completed",
        Some("success"),
    );
    m.insert(
        format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs/{RUN_ID}"),
        json_ok(&fork_run, None, "REQ-3"),
    );
    assert_eq!(
        observe_github_ci(
            &MockTransport::new(m),
            &base_request(),
            &CiEvidenceLimits::default()
        ),
        Err(CiError::RepositoryMismatch)
    );

    // 4. Spliced job run_url from another repository.
    let mut m = happy_transport_map();
    let mut jobs = default_jobs_vec();
    jobs[0]["run_url"] = json!(format!(
        "{GITHUB_API_ORIGIN}/repos/other/repo/actions/runs/{RUN_ID}"
    ));
    m.insert(
        format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs/{RUN_ID}/attempts/1/jobs?per_page=100&page=1"),
        json_ok(&json!({"total_count": 2, "jobs": jobs}), None, "REQ-5"),
    );
    assert_eq!(
        observe_github_ci(
            &MockTransport::new(m),
            &base_request(),
            &CiEvidenceLimits::default()
        ),
        Err(CiError::RepositoryMismatch)
    );
}

#[test]
fn handles_reruns_and_rejects_stale_or_mixed_attempts() {
    let run_att2 = run_json(
        RUN_ID,
        REPO_ID,
        REPO_NAME,
        REPO_ID,
        SHA,
        WORKFLOW_ID,
        WORKFLOW_PATH,
        2,
        "completed",
        Some("success"),
    );
    let mut jobs_att2 = default_jobs_vec();
    for j in &mut jobs_att2 {
        j["run_attempt"] = json!(2);
    }

    let build_att2_map = |jobs: Vec<Value>| {
        let mut m = BTreeMap::new();
        m.insert(
            format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}"),
            json_ok(&repo_json(REPO_ID, REPO_NAME, false), None, "R1"),
        );
        m.insert(
            format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs?head_sha={SHA}&per_page=100&page=1"),
            json_ok(&json!({"total_count": 1, "workflow_runs": [run_att2.clone()]}), None, "R2"),
        );
        m.insert(
            format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs/{RUN_ID}"),
            json_ok(&run_att2, None, "R3"),
        );
        m.insert(
            format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs/{RUN_ID}/attempts/2"),
            json_ok(&run_att2, None, "R4"),
        );
        m.insert(
            format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs/{RUN_ID}/attempts/2/jobs?per_page=100&page=1"),
            json_ok(&json!({"total_count": 2, "jobs": jobs}), None, "R5"),
        );
        m
    };

    // 1. Stale attempt 1 requested while latest attempt is 2 -> REJECTED.
    let mut req_stale = base_request();
    req_stale.expected_attempt = Some(1);
    assert_eq!(
        observe_github_ci(
            &MockTransport::new(build_att2_map(jobs_att2.clone())),
            &req_stale,
            &CiEvidenceLimits::default()
        ),
        Err(CiError::AttemptMismatch)
    );

    // 2. Latest clean rerun attempt 2 -> OBSERVED_CI_PASS with is_rerun = true.
    let mut req_att2 = base_request();
    req_att2.expected_attempt = Some(2);
    let rec = observe_github_ci(
        &MockTransport::new(build_att2_map(jobs_att2.clone())),
        &req_att2,
        &CiEvidenceLimits::default(),
    )
    .unwrap();
    assert!(rec.is_rerun);
    assert_eq!(rec.run_attempt, 2);
    assert_eq!(rec.latest_run_attempt, 2);

    // 3. Mixed attempt (job from attempt 1 inside attempt 2 response) -> REJECTED.
    let mut mixed_jobs = jobs_att2;
    mixed_jobs[1]["run_attempt"] = json!(1);
    assert_eq!(
        observe_github_ci(
            &MockTransport::new(build_att2_map(mixed_jobs)),
            &req_att2,
            &CiEvidenceLimits::default()
        ),
        Err(CiError::AttemptMismatch)
    );

    // 4. Downgrade tamper in imported bundle: runs_pages says attempt 2, run_response downgraded to 1.
    let mut bundle = happy_bundle_json();
    bundle["runs_pages"][0]["workflow_runs"][0]["run_attempt"] = json!(2);
    assert_eq!(
        import_github_ci_bundle(
            &bundle.to_string(),
            &base_request(),
            &CiEvidenceLimits::default()
        ),
        Err(CiError::AttemptMismatch)
    );
}

#[test]
fn rejects_skipped_cancelled_pending_and_failed_at_run_job_and_step_levels() {
    // Run-level adverse & pending states.
    for (status, conclusion, expected) in [
        (
            "completed",
            Some("skipped"),
            CiError::AdverseOutcome(AdverseReason::Skipped),
        ),
        (
            "completed",
            Some("cancelled"),
            CiError::AdverseOutcome(AdverseReason::Cancelled),
        ),
        (
            "completed",
            Some("failure"),
            CiError::AdverseOutcome(AdverseReason::Failed),
        ),
        (
            "completed",
            Some("timed_out"),
            CiError::AdverseOutcome(AdverseReason::TimedOut),
        ),
        (
            "completed",
            Some("neutral"),
            CiError::AdverseOutcome(AdverseReason::Neutral),
        ),
        (
            "completed",
            Some("startup_failure"),
            CiError::AdverseOutcome(AdverseReason::StartupFailure),
        ),
        ("in_progress", None, CiError::PendingOrIncomplete),
        ("queued", None, CiError::PendingOrIncomplete),
        ("waiting", None, CiError::PendingOrIncomplete),
    ] {
        let mut bundle = happy_bundle_json();
        for key in ["run_response", "attempt_response"] {
            bundle[key]["status"] = json!(status);
            bundle[key]["conclusion"] = json!(conclusion);
        }
        bundle["runs_pages"][0]["workflow_runs"][0]["status"] = json!(status);
        bundle["runs_pages"][0]["workflow_runs"][0]["conclusion"] = json!(conclusion);
        assert_eq!(
            import_github_ci_bundle(
                &bundle.to_string(),
                &base_request(),
                &CiEvidenceLimits::default()
            ),
            Err(expected),
            "run status={status} conclusion={conclusion:?}"
        );
    }

    // Required job-level adverse & pending states (even if run conclusion was forged to "success").
    for (status, conclusion, expected) in [
        (
            "completed",
            Some("skipped"),
            CiError::AdverseOutcome(AdverseReason::Skipped),
        ),
        (
            "completed",
            Some("cancelled"),
            CiError::AdverseOutcome(AdverseReason::Cancelled),
        ),
        (
            "completed",
            Some("failure"),
            CiError::AdverseOutcome(AdverseReason::Failed),
        ),
        ("in_progress", None, CiError::PendingOrIncomplete),
    ] {
        let mut bundle = happy_bundle_json();
        bundle["jobs_pages"][0]["jobs"][1]["status"] = json!(status);
        bundle["jobs_pages"][0]["jobs"][1]["conclusion"] = json!(conclusion);
        assert_eq!(
            import_github_ci_bundle(
                &bundle.to_string(),
                &base_request(),
                &CiEvidenceLimits::default()
            ),
            Err(expected),
            "job status={status} conclusion={conclusion:?}"
        );
    }

    // Required step-level adverse & pending states.
    for (status, conclusion, expected) in [
        (
            "completed",
            Some("skipped"),
            CiError::AdverseOutcome(AdverseReason::Skipped),
        ),
        (
            "completed",
            Some("cancelled"),
            CiError::AdverseOutcome(AdverseReason::Cancelled),
        ),
        (
            "completed",
            Some("failure"),
            CiError::AdverseOutcome(AdverseReason::Failed),
        ),
        ("in_progress", None, CiError::PendingOrIncomplete),
    ] {
        let mut bundle = happy_bundle_json();
        bundle["jobs_pages"][0]["jobs"][1]["steps"][1]["status"] = json!(status);
        bundle["jobs_pages"][0]["jobs"][1]["steps"][1]["conclusion"] = json!(conclusion);
        assert_eq!(
            import_github_ci_bundle(
                &bundle.to_string(),
                &base_request(),
                &CiEvidenceLimits::default()
            ),
            Err(expected),
            "step status={status} conclusion={conclusion:?}"
        );
    }

    // Non-required job failed/cancelled/pending while run forged as success -> REJECTED.
    for (status, conclusion, expected) in [
        (
            "completed",
            Some("failure"),
            CiError::AdverseOutcome(AdverseReason::Failed),
        ),
        (
            "completed",
            Some("cancelled"),
            CiError::AdverseOutcome(AdverseReason::Cancelled),
        ),
        ("queued", None, CiError::PendingOrIncomplete),
    ] {
        let mut bundle = happy_bundle_json();
        let extra = job_json(
            165_009_159_999,
            "unlisted-job",
            REPO_NAME,
            RUN_ID,
            1,
            SHA,
            status,
            conclusion,
            json!([]),
        );
        bundle["jobs_pages"][0]["total_count"] = json!(3);
        bundle["jobs_pages"][0]["jobs"]
            .as_array_mut()
            .unwrap()
            .push(extra);
        assert_eq!(
            import_github_ci_bundle(
                &bundle.to_string(),
                &base_request(),
                &CiEvidenceLimits::default()
            ),
            Err(expected)
        );
    }
}

#[test]
fn rejects_missing_data_duplicates_and_ambiguous_runs() {
    // 1. Missing required job.
    let mut bundle = happy_bundle_json();
    bundle["jobs_pages"][0]["jobs"]
        .as_array_mut()
        .unwrap()
        .pop();
    bundle["jobs_pages"][0]["total_count"] = json!(1);
    assert_eq!(
        import_github_ci_bundle(
            &bundle.to_string(),
            &base_request(),
            &CiEvidenceLimits::default()
        ),
        Err(CiError::AdverseOutcome(AdverseReason::MissingRequiredJob))
    );

    // 2. Missing required step.
    let mut bundle = happy_bundle_json();
    bundle["jobs_pages"][0]["jobs"][1]["steps"]
        .as_array_mut()
        .unwrap()
        .pop();
    assert_eq!(
        import_github_ci_bundle(
            &bundle.to_string(),
            &base_request(),
            &CiEvidenceLimits::default()
        ),
        Err(CiError::AdverseOutcome(AdverseReason::MissingRequiredStep))
    );

    // 3. Duplicate job ID.
    let mut bundle = happy_bundle_json();
    let dup = bundle["jobs_pages"][0]["jobs"][0].clone();
    bundle["jobs_pages"][0]["jobs"]
        .as_array_mut()
        .unwrap()
        .push(dup);
    bundle["jobs_pages"][0]["total_count"] = json!(3);
    assert_eq!(
        import_github_ci_bundle(
            &bundle.to_string(),
            &base_request(),
            &CiEvidenceLimits::default()
        ),
        Err(CiError::DuplicateEvidence)
    );

    // 4. Duplicate required job name with different job ID.
    let mut bundle = happy_bundle_json();
    let mut dup_name = bundle["jobs_pages"][0]["jobs"][0].clone();
    dup_name["id"] = json!(999_999_999);
    bundle["jobs_pages"][0]["jobs"]
        .as_array_mut()
        .unwrap()
        .push(dup_name);
    bundle["jobs_pages"][0]["total_count"] = json!(3);
    assert_eq!(
        import_github_ci_bundle(
            &bundle.to_string(),
            &base_request(),
            &CiEvidenceLimits::default()
        ),
        Err(CiError::DuplicateEvidence)
    );

    // 5. Duplicate step number.
    let mut bundle = happy_bundle_json();
    let dup_step = bundle["jobs_pages"][0]["jobs"][1]["steps"][1].clone();
    bundle["jobs_pages"][0]["jobs"][1]["steps"]
        .as_array_mut()
        .unwrap()
        .push(dup_step);
    assert_eq!(
        import_github_ci_bundle(
            &bundle.to_string(),
            &base_request(),
            &CiEvidenceLimits::default()
        ),
        Err(CiError::DuplicateEvidence)
    );

    // 6. Duplicate required step name with distinct step number.
    let mut bundle = happy_bundle_json();
    let mut dup_step = bundle["jobs_pages"][0]["jobs"][1]["steps"][1].clone();
    dup_step["number"] = json!(99);
    bundle["jobs_pages"][0]["jobs"][1]["steps"]
        .as_array_mut()
        .unwrap()
        .push(dup_step);
    assert_eq!(
        import_github_ci_bundle(
            &bundle.to_string(),
            &base_request(),
            &CiEvidenceLimits::default()
        ),
        Err(CiError::DuplicateEvidence)
    );

    // 7. Duplicate JSON keys rejected by strict JSON parser.
    let raw = happy_bundle_json().to_string().replacen(
        r#""bundle_version":"0.2.0""#,
        r#""bundle_version":"0.2.0","bundle_version":"0.2.0""#,
        1,
    );
    assert_eq!(
        import_github_ci_bundle(&raw, &base_request(), &CiEvidenceLimits::default()),
        Err(CiError::InvalidPayload)
    );

    // 8. Ambiguous multiple runs for same SHA+workflow when --run-id omitted.
    let mut bundle = happy_bundle_json();
    let second_run = run_json(
        RUN_ID + 5,
        REPO_ID,
        REPO_NAME,
        REPO_ID,
        SHA,
        WORKFLOW_ID,
        WORKFLOW_PATH,
        1,
        "completed",
        Some("failure"),
    );
    bundle["runs_pages"][0]["total_count"] = json!(2);
    bundle["runs_pages"][0]["workflow_runs"]
        .as_array_mut()
        .unwrap()
        .push(second_run);
    let mut req_no_run_id = base_request();
    req_no_run_id.expected_run_id = None;
    assert_eq!(
        import_github_ci_bundle(
            &bundle.to_string(),
            &req_no_run_id,
            &CiEvidenceLimits::default()
        ),
        Err(CiError::AmbiguousRuns)
    );

    // 9. Truncated pagination (total_count > observed items).
    let mut bundle = happy_bundle_json();
    bundle["jobs_pages"][0]["total_count"] = json!(3);
    assert_eq!(
        import_github_ci_bundle(
            &bundle.to_string(),
            &base_request(),
            &CiEvidenceLimits::default()
        ),
        Err(CiError::PaginationError)
    );
}

#[test]
fn rejects_pagination_attacks_and_api_failures() {
    // Link header parser & origin/path/monotonic checks.
    assert_eq!(
        parse_next_link(Some("<https://api.github.com/a?page=2>; rel=\"next\", <https://api.github.com/a?page=3>; rel=\"next\"")),
        Err(CiError::PaginationError)
    );
    assert_eq!(
        parse_next_link(Some("not-a-link")),
        Err(CiError::PaginationError)
    );

    assert_eq!(
        validate_next_page_url(
            "https://evil.example/repos/itswork-app/aivogt-assurance-core/actions/runs?head_sha=b3d774ce0869f7b9741dc798c8962f58aa439fe5&page=2",
            REPO_NAME,
            REPO_ID,
            "/actions/runs",
            2,
            Some(SHA)
        ),
        Err(CiError::PaginationError)
    );
    assert_eq!(
        validate_next_page_url(
            &format!("{GITHUB_API_ORIGIN}/repos/other/repo/actions/runs?head_sha={SHA}&page=2"),
            REPO_NAME,
            REPO_ID,
            "/actions/runs",
            2,
            Some(SHA)
        ),
        Err(CiError::PaginationError)
    );
    assert_eq!(
        validate_next_page_url(
            &format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs?head_sha={SHA}&page=1"),
            REPO_NAME,
            REPO_ID,
            "/actions/runs",
            2,
            Some(SHA)
        ),
        Err(CiError::PaginationError)
    );

    // Changing total_count across pages -> PaginationError.
    let jobs = default_jobs_vec();
    let page2_url = format!(
        "{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs/{RUN_ID}/attempts/1/jobs?per_page=100&page=2"
    );
    let mut m = happy_transport_map();
    m.insert(
        format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs/{RUN_ID}/attempts/1/jobs?per_page=100&page=1"),
        json_ok(
            &json!({"total_count": 2, "jobs": [jobs[0].clone()]}),
            Some(&format!("<{page2_url}>; rel=\"next\"")),
            "P1",
        ),
    );
    m.insert(
        page2_url,
        json_ok(
            &json!({"total_count": 3, "jobs": [jobs[1].clone()]}),
            None,
            "P2",
        ),
    );
    assert_eq!(
        observe_github_ci(
            &MockTransport::new(m),
            &base_request(),
            &CiEvidenceLimits::default()
        ),
        Err(CiError::PaginationError)
    );

    // API failure modes: 500, 429, 403 rate limit, 403 forbidden, 404, 302 redirect, HTML content-type, timeout.
    for (status, extra_hdrs, expected) in [
        (500, vec![], CiError::ApiTransportFailed),
        (503, vec![], CiError::ApiTransportFailed),
        (429, vec![], CiError::ApiRateLimited),
        (
            403,
            vec![("x-ratelimit-remaining", "0")],
            CiError::ApiRateLimited,
        ),
        (403, vec![], CiError::ApiForbiddenOrUnauthorized),
        (404, vec![], CiError::ApiNotFound),
        (
            302,
            vec![("location", "https://evil.example")],
            CiError::ApiRedirectDenied,
        ),
    ] {
        let mut m = happy_transport_map();
        let mut headers = BTreeMap::new();
        headers.insert("content-type".into(), "application/json".into());
        for (k, v) in extra_hdrs {
            headers.insert(k.into(), v.into());
        }
        m.insert(
            format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}"),
            Ok(HttpResponse {
                status,
                headers,
                body: b"{}".to_vec(),
            }),
        );
        assert_eq!(
            observe_github_ci(
                &MockTransport::new(m),
                &base_request(),
                &CiEvidenceLimits::default()
            ),
            Err(expected),
            "HTTP {status}"
        );
    }

    // Non-JSON Content-Type rejected.
    let mut m = happy_transport_map();
    let mut headers = BTreeMap::new();
    headers.insert("content-type".into(), "text/html".into());
    m.insert(
        format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}"),
        Ok(HttpResponse {
            status: 200,
            headers,
            body: b"<html></html>".to_vec(),
        }),
    );
    assert_eq!(
        observe_github_ci(
            &MockTransport::new(m),
            &base_request(),
            &CiEvidenceLimits::default()
        ),
        Err(CiError::ApiProtocolViolation)
    );

    // HTTP parser handles 100 Continue + rejects malformed header lines.
    let parsed = parse_http_response(
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/2 200 \r\nContent-Type: application/json\r\n\r\n{\"ok\":true}",
    )
    .unwrap();
    assert_eq!(parsed.status, 200);
    assert_eq!(parsed.body, b"{\"ok\":true}");
    assert_eq!(
        parse_http_response(b"NOT_HTTP 200\r\n\r\n{}"),
        Err(CiError::ApiProtocolViolation)
    );
}

#[test]
fn enforces_private_repo_gate_token_hygiene_and_evidence_tamper_detection() {
    // 1. Private repo denied unless allow_private = true.
    let mut m = happy_transport_map();
    m.insert(
        format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}"),
        json_ok(&repo_json(REPO_ID, REPO_NAME, true), None, "REQ-1"),
    );
    assert_eq!(
        observe_github_ci(
            &MockTransport::new(m.clone()),
            &base_request(),
            &CiEvidenceLimits::default()
        ),
        Err(CiError::PrivateAccessDenied)
    );

    // 2. Private repo allowed when explicitly authorized, AND secret token never leaks into JSON.
    let mut req = base_request();
    req.allow_private = true;
    let fake_secret = "ghp_SyntheticTestTokenNeverLeaked123456";
    let rec = observe_github_ci(
        &MockTransport::new(m).with_secret(fake_secret),
        &req,
        &CiEvidenceLimits::default(),
    )
    .unwrap();
    assert!(rec.repository_private);
    assert_eq!(rec.auth_mode, AuthMode::AuthorizedTokenEnvRedacted);
    assert!(rec.token_redacted);
    let json_text = serde_json::to_string(&rec).unwrap();
    assert!(!json_text.contains(fake_secret));

    // 3. Defensive token-leak check trips if a hostile header echoes the secret token.
    let mut m_leak = happy_transport_map();
    m_leak.insert(
        format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}"),
        json_ok(&repo_json(REPO_ID, REPO_NAME, false), None, fake_secret),
    );
    assert_eq!(
        observe_github_ci(
            &MockTransport::new(m_leak).with_secret(fake_secret),
            &base_request(),
            &CiEvidenceLimits::default(),
        ),
        Err(CiError::SecretLeakPrevented)
    );

    // 4. Token & env-var validation rejects header/config injection characters.
    assert!(!is_valid_env_var_name(""));
    assert!(!is_valid_env_var_name("1BAD"));
    assert!(!is_valid_env_var_name("BAD-NAME"));
    assert!(is_valid_env_var_name("GH_CI_READONLY_TOKEN"));
    assert!(!is_safe_bearer_token("abc\ndef"));
    assert!(!is_safe_bearer_token("abc\"def"));
    assert!(!is_safe_bearer_token("abc\\def"));
    assert!(!is_safe_bearer_token(""));
    assert!(CurlTransport::with_token_for_test(
        "bad\r\ntoken".into(),
        &CiEvidenceLimits::default()
    )
    .is_err());

    // 5. Evidence tamper detection rejects forged origin/status combinations even if rehashed!
    let imported = import_github_ci_bundle(
        &happy_bundle_json().to_string(),
        &base_request(),
        &CiEvidenceLimits::default(),
    )
    .unwrap();
    let mut forged: CiEvidenceRecord = imported.clone();
    forged.status = CiEvidenceStatus::ObservedCiPass;
    forged.evidence_digest = aivogt_ci_github::model::compute_evidence_digest(&forged).unwrap();
    assert_eq!(
        verify_ci_evidence_str(&serde_json::to_string(&forged).unwrap()),
        Err(CiError::EvidenceIntegrityError)
    );

    let mut stripped_non_claims: CiEvidenceRecord = rec.clone();
    stripped_non_claims.non_claims.clear();
    stripped_non_claims.evidence_digest =
        aivogt_ci_github::model::compute_evidence_digest(&stripped_non_claims).unwrap();
    assert_eq!(
        verify_ci_evidence_str(&serde_json::to_string(&stripped_non_claims).unwrap()),
        Err(CiError::EvidenceIntegrityError)
    );

    let mut altered_digest = serde_json::to_value(&rec).unwrap();
    altered_digest["run_number"] = json!(999);
    assert_eq!(
        verify_ci_evidence_str(&altered_digest.to_string()),
        Err(CiError::EvidenceIntegrityError)
    );
}

#[test]
fn live_curl_transport_rejects_non_official_urls_before_spawning() {
    let limits = CiEvidenceLimits::default();
    let transport = CurlTransport::public_unauthenticated(&limits);
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    for bad_url in [
        "http://api.github.com/repos/itswork-app/aivogt-assurance-core",
        "https://evil.example/repos/itswork-app/aivogt-assurance-core",
        "https://api.github.com@evil.example/repos/itswork-app/aivogt-assurance-core",
        "https://api.github.com/repos/itswork-app/aivogt-assurance-core/../other",
        "https://api.github.com/repos/itswork-app/aivogt-assurance-core#frag",
        "https://api.github.com/repos/itswork-app/aivogt-assurance-core\"injected",
    ] {
        assert_eq!(
            transport.get(bad_url, 1024, deadline),
            Err(CiError::ApiProtocolViolation),
            "expected protocol violation for {bad_url}"
        );
    }
}

struct SequenceTransport {
    queues: Mutex<BTreeMap<String, VecDeque<Result<HttpResponse, CiError>>>>,
    calls: Mutex<Vec<String>>,
}

impl SequenceTransport {
    fn from_single_map(map: BTreeMap<String, Result<HttpResponse, CiError>>) -> Self {
        let mut queues = BTreeMap::new();
        for (k, v) in map {
            let mut q = VecDeque::new();
            q.push_back(v);
            queues.insert(k, q);
        }
        Self {
            queues: Mutex::new(queues),
            calls: Mutex::new(Vec::new()),
        }
    }

    fn push_response(&self, url: &str, resp: Result<HttpResponse, CiError>) {
        self.queues
            .lock()
            .unwrap()
            .entry(url.to_owned())
            .or_default()
            .push_back(resp);
    }

    fn calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }
}

impl GitHubTransport for SequenceTransport {
    fn get(
        &self,
        url: &str,
        max_bytes: usize,
        _deadline: Instant,
    ) -> Result<HttpResponse, CiError> {
        self.calls.lock().unwrap().push(url.to_owned());
        let mut guard = self.queues.lock().unwrap();
        let queue = guard.get_mut(url).ok_or(CiError::ApiNotFound)?;
        let entry = if queue.len() > 1 {
            queue.pop_front().unwrap()
        } else {
            queue.front().cloned().ok_or(CiError::ApiNotFound)?
        };
        let resp = entry?;
        if resp.body.len() > max_bytes {
            return Err(CiError::ResponseLimitExceeded);
        }
        Ok(resp)
    }

    fn auth_mode(&self) -> AuthMode {
        AuthMode::UnauthenticatedPublicApi
    }
}

#[test]
fn finding1_rejects_contradictory_run_and_attempt_status_or_conclusion() {
    let run_url = format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs/{RUN_ID}");

    // 1. Live: run_response reports completed/failure while attempt_response claims completed/success.
    for (run_status, run_conclusion, expected) in [
        (
            "completed",
            Some("failure"),
            CiError::AdverseOutcome(AdverseReason::Failed),
        ),
        (
            "completed",
            Some("cancelled"),
            CiError::AdverseOutcome(AdverseReason::Cancelled),
        ),
        (
            "completed",
            Some("skipped"),
            CiError::AdverseOutcome(AdverseReason::Skipped),
        ),
        ("in_progress", None, CiError::PendingOrIncomplete),
    ] {
        let mut m = happy_transport_map();
        let bad_latest = run_json(
            RUN_ID,
            REPO_ID,
            REPO_NAME,
            REPO_ID,
            SHA,
            WORKFLOW_ID,
            WORKFLOW_PATH,
            1,
            run_status,
            run_conclusion,
        );
        m.insert(run_url.clone(), json_ok(&bad_latest, None, "REQ-3-BAD"));
        assert_eq!(
            observe_github_ci(
                &MockTransport::new(m),
                &base_request(),
                &CiEvidenceLimits::default()
            ),
            Err(expected),
            "live contradictory latest run status={run_status} conclusion={run_conclusion:?}"
        );

        // 2. Imported bundle: run_response contradicts attempt_response.
        let mut bundle = happy_bundle_json();
        bundle["run_response"]["status"] = json!(run_status);
        bundle["run_response"]["conclusion"] = json!(run_conclusion);
        assert_eq!(
            import_github_ci_bundle(
                &bundle.to_string(),
                &base_request(),
                &CiEvidenceLimits::default()
            ),
            Err(expected),
            "imported contradictory run_response status={run_status} conclusion={run_conclusion:?}"
        );
    }

    // 3. Imported bundle: runs_pages listing says completed/failure for same attempt while run_response/attempt_response claim success.
    let mut bundle = happy_bundle_json();
    bundle["runs_pages"][0]["workflow_runs"][0]["status"] = json!("completed");
    bundle["runs_pages"][0]["workflow_runs"][0]["conclusion"] = json!("failure");
    assert_eq!(
        import_github_ci_bundle(
            &bundle.to_string(),
            &base_request(),
            &CiEvidenceLimits::default()
        ),
        Err(CiError::AdverseOutcome(AdverseReason::Failed))
    );

    // 4. Imported bundle: runs_pages says in_progress/null for same attempt while run_response claims completed/success.
    let mut bundle = happy_bundle_json();
    bundle["runs_pages"][0]["workflow_runs"][0]["status"] = json!("in_progress");
    bundle["runs_pages"][0]["workflow_runs"][0]["conclusion"] = Value::Null;
    assert_eq!(
        import_github_ci_bundle(
            &bundle.to_string(),
            &base_request(),
            &CiEvidenceLimits::default()
        ),
        Err(CiError::PendingOrIncomplete)
    );
}

#[test]
fn finding2_normalizes_valid_ref_qualified_workflow_paths_and_rejects_malformed_or_mismatched() {
    // 1. Valid @ref forms (branch, full refs/heads/..., tag, exact head SHA) work for live & imported.
    for valid_ref in ["main", "refs/heads/main", "release/v1.0.0", SHA] {
        let qualified = format!("{WORKFLOW_PATH}@{valid_ref}");
        let run = run_json(
            RUN_ID,
            REPO_ID,
            REPO_NAME,
            REPO_ID,
            SHA,
            WORKFLOW_ID,
            &qualified,
            1,
            "completed",
            Some("success"),
        );

        let mut m = happy_transport_map();
        m.insert(
            format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs?head_sha={SHA}&per_page=100&page=1"),
            json_ok(&json!({"total_count": 1, "workflow_runs": [run.clone()]}), None, "R2"),
        );
        m.insert(
            format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs/{RUN_ID}"),
            json_ok(&run, None, "R3"),
        );
        m.insert(
            format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs/{RUN_ID}/attempts/1"),
            json_ok(&run, None, "R4"),
        );

        let live = observe_github_ci(
            &MockTransport::new(m),
            &base_request(),
            &CiEvidenceLimits::default(),
        )
        .unwrap_or_else(|e| panic!("expected live pass for {qualified}, got {e:?}"));
        assert_eq!(live.workflow_path, WORKFLOW_PATH);
        assert_eq!(live.workflow_id, WORKFLOW_ID);
        assert_eq!(live.repository_id, REPO_ID);
        assert_eq!(live.commit_sha, SHA);
        assert_eq!(live.status, CiEvidenceStatus::ObservedCiPass);
        assert!(verify_ci_evidence_str(&serde_json::to_string(&live).unwrap()).is_ok());

        // Imported bundle with @ref still stays UNVERIFIED and passes verify-ci-evidence as imported.
        let mut bundle = happy_bundle_json();
        bundle["runs_pages"][0]["workflow_runs"][0]["path"] = json!(qualified);
        bundle["run_response"]["path"] = json!(qualified);
        bundle["attempt_response"]["path"] = json!(qualified);
        let imported = import_github_ci_bundle(
            &bundle.to_string(),
            &base_request(),
            &CiEvidenceLimits::default(),
        )
        .unwrap_or_else(|e| panic!("expected import unverified for {qualified}, got {e:?}"));
        assert_eq!(imported.workflow_path, WORKFLOW_PATH);
        assert_eq!(
            imported.evidence_origin,
            EvidenceOrigin::ImportedUnauthenticatedJson
        );
        assert_eq!(imported.status, CiEvidenceStatus::Unverified);
        let verified = verify_ci_evidence_str(&serde_json::to_string(&imported).unwrap()).unwrap();
        assert_eq!(verified.origin, EvidenceOrigin::ImportedUnauthenticatedJson);
        assert_eq!(verified.status, CiEvidenceStatus::Unverified);
    }

    // 2. Malformed @ref, cross-repo reusable path, double @, traversal, or mismatched 40-char SHA ref -> REJECTED.
    for bad_path in [
        format!("{WORKFLOW_PATH}@"),
        format!("{WORKFLOW_PATH}@main@extra"),
        format!("{WORKFLOW_PATH}@../escape"),
        format!("{WORKFLOW_PATH}@refs//heads/main"),
        format!("{WORKFLOW_PATH}@/leading"),
        format!("{WORKFLOW_PATH}@trailing/"),
        format!("{WORKFLOW_PATH}@bad..ref"),
        format!("{WORKFLOW_PATH}@bad ref"),
        format!("{WORKFLOW_PATH}@ref.lock"),
        format!("{WORKFLOW_PATH}@.hidden"),
        format!("{WORKFLOW_PATH}@{OTHER_SHA}"),
        format!("other-owner/other-repo/{WORKFLOW_PATH}@main"),
        ".github/workflows/other.yml@main".to_string(),
    ] {
        let mut bundle = happy_bundle_json();
        bundle["runs_pages"][0]["workflow_runs"][0]["path"] = json!(bad_path);
        bundle["run_response"]["path"] = json!(bad_path);
        bundle["attempt_response"]["path"] = json!(bad_path);
        assert!(
            import_github_ci_bundle(
                &bundle.to_string(),
                &base_request(),
                &CiEvidenceLimits::default()
            )
            .is_err(),
            "expected rejection for malformed/mismatched workflow path: {bad_path}"
        );
    }

    // 3. Conflicting workflow_id even with valid @main path -> rejected.
    let mut bundle = happy_bundle_json();
    let qualified = format!("{WORKFLOW_PATH}@main");
    bundle["runs_pages"][0]["workflow_runs"][0]["path"] = json!(qualified);
    bundle["run_response"]["path"] = json!(qualified);
    bundle["attempt_response"]["path"] = json!(qualified);
    bundle["runs_pages"][0]["workflow_runs"][0]["workflow_id"] = json!(WORKFLOW_ID + 99);
    bundle["run_response"]["workflow_id"] = json!(WORKFLOW_ID + 99);
    bundle["attempt_response"]["workflow_id"] = json!(WORKFLOW_ID + 99);
    assert_eq!(
        import_github_ci_bundle(
            &bundle.to_string(),
            &base_request(),
            &CiEvidenceLimits::default()
        ),
        Err(CiError::NoMatchingRun)
    );

    // 4. Conflicting refs between run_response (@main) and attempt_response (@other) -> rejected.
    let mut bundle = happy_bundle_json();
    bundle["runs_pages"][0]["workflow_runs"][0]["path"] = json!(format!("{WORKFLOW_PATH}@main"));
    bundle["run_response"]["path"] = json!(format!("{WORKFLOW_PATH}@main"));
    bundle["attempt_response"]["path"] = json!(format!("{WORKFLOW_PATH}@other-branch"));
    assert_eq!(
        import_github_ci_bundle(
            &bundle.to_string(),
            &base_request(),
            &CiEvidenceLimits::default()
        ),
        Err(CiError::WorkflowMismatch)
    );
}

#[test]
fn finding3_refetches_latest_run_after_jobs_and_rejects_race_rerun_or_non_success() {
    let run_url = format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs/{RUN_ID}");
    let jobs_url = format!(
        "{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs/{RUN_ID}/attempts/1/jobs?per_page=100&page=1"
    );

    // 1. Clean live observation must re-fetch run_url AFTER reading all jobs.
    let transport = SequenceTransport::from_single_map(happy_transport_map());
    let rec = observe_github_ci(&transport, &base_request(), &CiEvidenceLimits::default()).unwrap();
    let calls = transport.calls();
    let last_jobs_pos = calls.iter().rposition(|u| u == &jobs_url).unwrap();
    let last_run_pos = calls.iter().rposition(|u| u == &run_url).unwrap();
    assert!(
        last_run_pos > last_jobs_pos,
        "expected post-jobs re-fetch of latest run after jobs; call order: {calls:?}"
    );
    assert_eq!(rec.raw_response_sha256s.len(), 6);
    assert_eq!(rec.api_request_ids.len(), 6);

    // 2. Race rerun: attempt 1 succeeded initially, jobs for attempt 1 succeeded,
    //    then rerun attempt 2 starts (in_progress) before post-jobs re-fetch -> MUST reject!
    let transport = SequenceTransport::from_single_map(happy_transport_map());
    let rerun_pending = run_json(
        RUN_ID,
        REPO_ID,
        REPO_NAME,
        REPO_ID,
        SHA,
        WORKFLOW_ID,
        WORKFLOW_PATH,
        2,
        "in_progress",
        None,
    );
    transport.push_response(
        &run_url,
        json_ok(&rerun_pending, None, "REQ-6-RACE-PENDING"),
    );
    assert_eq!(
        observe_github_ci(&transport, &base_request(), &CiEvidenceLimits::default()),
        Err(CiError::AttemptMismatch)
    );

    // 3. Race rerun already completed on attempt 2 while attempt 1 jobs were read -> MUST reject!
    let transport = SequenceTransport::from_single_map(happy_transport_map());
    let rerun_done = run_json(
        RUN_ID,
        REPO_ID,
        REPO_NAME,
        REPO_ID,
        SHA,
        WORKFLOW_ID,
        WORKFLOW_PATH,
        2,
        "completed",
        Some("success"),
    );
    transport.push_response(&run_url, json_ok(&rerun_done, None, "REQ-6-RACE-DONE"));
    assert_eq!(
        observe_github_ci(&transport, &base_request(), &CiEvidenceLimits::default()),
        Err(CiError::AttemptMismatch)
    );

    // 4. Post-jobs re-fetch shows same attempt 1 transitioned to non-success (failed/pending) -> MUST reject!
    for (status, conclusion, expected) in [
        (
            "completed",
            Some("failure"),
            CiError::AdverseOutcome(AdverseReason::Failed),
        ),
        (
            "completed",
            Some("cancelled"),
            CiError::AdverseOutcome(AdverseReason::Cancelled),
        ),
        ("in_progress", None, CiError::PendingOrIncomplete),
    ] {
        let transport = SequenceTransport::from_single_map(happy_transport_map());
        let degraded = run_json(
            RUN_ID,
            REPO_ID,
            REPO_NAME,
            REPO_ID,
            SHA,
            WORKFLOW_ID,
            WORKFLOW_PATH,
            1,
            status,
            conclusion,
        );
        transport.push_response(&run_url, json_ok(&degraded, None, "REQ-6-DEGRADED"));
        assert_eq!(
            observe_github_ci(&transport, &base_request(), &CiEvidenceLimits::default()),
            Err(expected),
            "post-jobs status={status} conclusion={conclusion:?}"
        );
    }

    // 5. Imported bundle with optional post_jobs_run_response showing superseded rerun or failure -> MUST reject!
    let mut bundle = happy_bundle_json();
    bundle["post_jobs_run_response"] = rerun_pending;
    assert_eq!(
        import_github_ci_bundle(
            &bundle.to_string(),
            &base_request(),
            &CiEvidenceLimits::default()
        ),
        Err(CiError::AttemptMismatch)
    );

    let mut bundle = happy_bundle_json();
    bundle["post_jobs_run_response"] = run_json(
        RUN_ID,
        REPO_ID,
        REPO_NAME,
        REPO_ID,
        SHA,
        WORKFLOW_ID,
        WORKFLOW_PATH,
        1,
        "completed",
        Some("failure"),
    );
    assert_eq!(
        import_github_ci_bundle(
            &bundle.to_string(),
            &base_request(),
            &CiEvidenceLimits::default()
        ),
        Err(CiError::AdverseOutcome(AdverseReason::Failed))
    );

    // 6. Imported bundle with matching post_jobs_run_response stays UNVERIFIED.
    let mut bundle = happy_bundle_json();
    bundle["post_jobs_run_response"] = bundle["run_response"].clone();
    let imported = import_github_ci_bundle(
        &bundle.to_string(),
        &base_request(),
        &CiEvidenceLimits::default(),
    )
    .unwrap();
    assert_eq!(
        imported.evidence_origin,
        EvidenceOrigin::ImportedUnauthenticatedJson
    );
    assert_eq!(imported.status, CiEvidenceStatus::Unverified);
}

// P3-C.2B: exercise the same endpoint evidence through live transport and imported JSON.
fn transport_for_bundle(bundle: &Value) -> SequenceTransport {
    let run_url = format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs/{RUN_ID}");
    let list_url = format!(
        "{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs?head_sha={SHA}&per_page=100&page=1"
    );
    let mut map = happy_transport_map();
    let page = &bundle["runs_pages"][0];
    map.insert(
        list_url,
        json_ok(
            &json!({"total_count": page["total_count"], "workflow_runs": page["workflow_runs"]}),
            None,
            "P3C2B-LIST",
        ),
    );
    map.insert(
        run_url.clone(),
        json_ok(&bundle["run_response"], None, "P3C2B-RUN"),
    );
    map.insert(
        format!("{run_url}/attempts/1"),
        json_ok(&bundle["attempt_response"], None, "P3C2B-ATTEMPT"),
    );
    let transport = SequenceTransport::from_single_map(map);
    if let Some(post) = bundle.get("post_jobs_run_response") {
        transport.push_response(&run_url, json_ok(post, None, "P3C2B-FINAL"));
    }
    transport
}

fn assert_both_bundle_paths(
    bundle: &Value,
    request: &CiEvidenceRequest,
    expected: Option<CiError>,
) {
    let limits = CiEvidenceLimits::default();
    let live = observe_github_ci(&transport_for_bundle(bundle), request, &limits);
    let imported = import_github_ci_bundle(&bundle.to_string(), request, &limits);
    if let Some(error) = expected {
        assert_eq!(live.unwrap_err(), error, "live evidence: {bundle}");
        assert_eq!(imported.unwrap_err(), error, "imported evidence: {bundle}");
    } else {
        let live = live.unwrap();
        let imported = imported.unwrap();
        assert_eq!(live.status, CiEvidenceStatus::ObservedCiPass);
        assert_eq!(imported.status, CiEvidenceStatus::Unverified);
        assert_eq!(live.workflow_path, WORKFLOW_PATH);
        assert_eq!(imported.workflow_path, WORKFLOW_PATH);
    }
}

#[test]
fn p3c2b_ref_conflicts_cannot_hide_behind_missing_ref() {
    let qualified = |r: &str| json!(format!("{WORKFLOW_PATH}@{r}"));
    // Listing vs attempt, listing vs final, attempt vs final. Initial bare path
    // must not break consistency between any two qualified observations.
    for (listed, attempt, final_ref) in [
        (Some("main"), Some("release"), None),
        (Some("main"), None, Some("release")),
        (None, Some("main"), Some("release")),
    ] {
        let mut bundle = happy_bundle_json();
        bundle["post_jobs_run_response"] = bundle["run_response"].clone();
        if let Some(r) = listed {
            bundle["runs_pages"][0]["workflow_runs"][0]["path"] = qualified(r);
        }
        if let Some(r) = attempt {
            bundle["attempt_response"]["path"] = qualified(r);
        }
        if let Some(r) = final_ref {
            bundle["post_jobs_run_response"]["path"] = qualified(r);
        }
        assert_both_bundle_paths(&bundle, &base_request(), Some(CiError::WorkflowMismatch));
    }
    // Bare paths are compatible with one consistent nonempty ref.
    let mut bundle = happy_bundle_json();
    bundle["runs_pages"][0]["workflow_runs"][0]["path"] = qualified("main");
    bundle["attempt_response"]["path"] = qualified("main");
    bundle["post_jobs_run_response"] = bundle["run_response"].clone();
    assert_both_bundle_paths(&bundle, &base_request(), None);
    // Imported bundles without optional final response still bind listing and attempt.
    bundle
        .as_object_mut()
        .unwrap()
        .remove("post_jobs_run_response");
    bundle["attempt_response"]["path"] = qualified("release");
    assert_eq!(
        import_github_ci_bundle(
            &bundle.to_string(),
            &base_request(),
            &CiEvidenceLimits::default()
        ),
        Err(CiError::WorkflowMismatch)
    );
}

#[test]
fn p3c2b_valid_plus_ref_participates_in_matching_and_ambiguity() {
    let qualified = json!(format!("{WORKFLOW_PATH}@release/v1.2.3+build.1"));
    let mut bundle = happy_bundle_json();
    bundle["runs_pages"][0]["workflow_runs"][0]["path"] = qualified.clone();
    bundle["run_response"]["path"] = qualified.clone();
    bundle["attempt_response"]["path"] = qualified.clone();
    bundle["post_jobs_run_response"] = bundle["run_response"].clone();
    assert_both_bundle_paths(&bundle, &base_request(), None);

    let mut bundle = happy_bundle_json();
    let mut sibling = bundle["run_response"].clone();
    sibling["id"] = json!(RUN_ID + 1);
    sibling["path"] = qualified;
    sibling["url"] = json!(format!(
        "{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs/{}",
        RUN_ID + 1
    ));
    sibling["html_url"] = json!(format!(
        "https://github.com/{REPO_NAME}/actions/runs/{}",
        RUN_ID + 1
    ));
    bundle["runs_pages"][0]["workflow_runs"]
        .as_array_mut()
        .unwrap()
        .push(sibling);
    bundle["runs_pages"][0]["total_count"] = json!(2);
    let mut request = base_request();
    request.expected_run_id = None;
    assert_both_bundle_paths(&bundle, &request, Some(CiError::AmbiguousRuns));
}

#[test]
fn p3c2b_explicit_stale_attempt_precedes_unrelated_adverse_outcome() {
    for (status, conclusion) in [
        ("completed", Some("failure")),
        ("completed", Some("cancelled")),
        ("in_progress", None),
    ] {
        let mut bundle = happy_bundle_json();
        let run = run_json(
            RUN_ID,
            REPO_ID,
            REPO_NAME,
            REPO_ID,
            SHA,
            WORKFLOW_ID,
            WORKFLOW_PATH,
            2,
            status,
            conclusion,
        );
        bundle["runs_pages"][0]["workflow_runs"][0] = run.clone();
        bundle["run_response"] = run;
        // The caller pinned attempt #1. Never classify attempt #2's result as #1.
        assert_both_bundle_paths(&bundle, &base_request(), Some(CiError::AttemptMismatch));
    }
}

#[test]
fn p3c2b_ref_policy_preserves_safe_git_chars_and_rejects_hidden_siblings() {
    use aivogt_ci_github::model::is_valid_workflow_ref;
    for valid in [
        "release/v1.2.3+build.1",
        "release/café",
        "topic/foo./bar",
        "release/a#b%1",
    ] {
        assert!(is_valid_workflow_ref(valid), "valid ref: {valid}");
    }
    for invalid in [
        "",
        "refs//heads/main",
        "../main",
        "heads/.hidden",
        "heads/foo.lock",
        "refs/main.",
        "refs/main@",
        "refs/a b",
        "refs/a\u{7f}b",
        "refs/a:b",
        "refs/a?b",
        "refs/a*b",
        "refs/a[b",
        "refs/a^b",
        "refs/a~b",
        "refs/a\\b",
    ] {
        assert!(!is_valid_workflow_ref(invalid), "invalid ref: {invalid}");
    }
    // A malformed qualifier on the same workflow cannot disappear before the
    // unpinned ambiguity decision.
    let mut bundle = happy_bundle_json();
    let mut sibling = bundle["run_response"].clone();
    sibling["id"] = json!(RUN_ID + 1);
    sibling["path"] = json!(format!("{WORKFLOW_PATH}@main@other"));
    sibling["url"] = json!(format!(
        "{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs/{}",
        RUN_ID + 1
    ));
    sibling["html_url"] = json!(format!(
        "https://github.com/{REPO_NAME}/actions/runs/{}",
        RUN_ID + 1
    ));
    bundle["runs_pages"][0]["workflow_runs"]
        .as_array_mut()
        .unwrap()
        .push(sibling);
    bundle["runs_pages"][0]["total_count"] = json!(2);
    let mut request = base_request();
    request.expected_run_id = None;
    assert_both_bundle_paths(&bundle, &request, Some(CiError::WorkflowMismatch));
}

// Follow-up review: a selected listing, detail and attempt must describe the
// same run, and an HTML URL prefix is not an identity proof.
#[test]
fn p3c2b_selected_run_identity_is_consistent_across_endpoints() {
    let mut bundle = happy_bundle_json();
    bundle["runs_pages"][0]["workflow_runs"][0]["head_repository"]["id"] = json!(REPO_ID + 1);
    assert_both_bundle_paths(&bundle, &base_request(), Some(CiError::RepositoryMismatch));

    let mut bundle = happy_bundle_json();
    bundle["attempt_response"]["html_url"] = json!(format!(
        "https://github.com/{REPO_NAME}/actions/runs/{RUN_ID}9"
    ));
    assert_both_bundle_paths(&bundle, &base_request(), Some(CiError::RepositoryMismatch));

    let mut bundle = happy_bundle_json();
    bundle["attempt_response"]["event"] = json!("pull_request");
    assert_both_bundle_paths(&bundle, &base_request(), Some(CiError::RunIdMismatch));

    let mut bundle = happy_bundle_json();
    bundle["post_jobs_run_response"] = bundle["run_response"].clone();
    bundle["post_jobs_run_response"]["event"] = json!("pull_request");
    assert_both_bundle_paths(&bundle, &base_request(), Some(CiError::RunIdMismatch));
}

#[test]
fn p3c2b_pagination_rejects_duplicate_and_changed_query_contract() {
    let run_list = format!(
        "{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs?head_sha={SHA}&per_page=100&page=2"
    );
    assert_eq!(
        parse_next_link(Some(&format!("<{run_list}>; rel=\"next\"; rel=\"next\""))),
        Err(CiError::PaginationError)
    );
    assert_eq!(
        validate_next_page_url(
            &format!("{run_list}&per_page=1"),
            REPO_NAME,
            REPO_ID,
            "/actions/runs",
            2,
            Some(SHA)
        ),
        Err(CiError::PaginationError)
    );
    let jobs_suffix = format!("/actions/runs/{RUN_ID}/attempts/1/jobs");
    let jobs_base = format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}{jobs_suffix}");
    assert_eq!(
        validate_next_page_url(
            &format!("{jobs_base}?per_page=100&page=2&head_sha={SHA}"),
            REPO_NAME,
            REPO_ID,
            &jobs_suffix,
            2,
            None
        ),
        Err(CiError::PaginationError)
    );

    // Changed per_page can shift offset and hide jobs even when total_count
    // and fabricated page items happen to add up to the declared count.
    let jobs = default_jobs_vec();
    for query in ["per_page=1&page=2", "page=2"] {
        let second = format!("{jobs_base}?{query}");
        let mut map = happy_transport_map();
        map.insert(
            format!("{jobs_base}?per_page=100&page=1"),
            json_ok(
                &json!({"total_count":2, "jobs":[jobs[0].clone()]}),
                Some(&format!("<{second}>; rel=\"next\"")),
                "JOB-PAGE-1",
            ),
        );
        map.insert(
            second,
            json_ok(
                &json!({"total_count":2, "jobs":[jobs[1].clone()]}),
                None,
                "JOB-PAGE-2",
            ),
        );
        assert_eq!(
            observe_github_ci(
                &MockTransport::new(map),
                &base_request(),
                &CiEvidenceLimits::default()
            ),
            Err(CiError::PaginationError)
        );
    }
}

#[test]
fn p3c2b_verified_record_rejects_impossible_internal_metadata_even_if_rehashed() {
    use aivogt_ci_github::model::compute_evidence_digest;
    let record = observe_github_ci(
        &MockTransport::new(happy_transport_map()),
        &base_request(),
        &CiEvidenceLimits::default(),
    )
    .unwrap();
    for index in 0..8 {
        let mut bad = record.clone();
        match index {
            0 => bad.runs_pagination.pages_fetched = 0,
            1 => {
                bad.jobs_pagination.observed_item_count = 1;
                bad.jobs_pagination.declared_total_count = 1;
            }
            2 => bad.sibling_runs_for_sha_and_workflow = 0,
            3 => bad.skipped_non_required_jobs = 999,
            4 => bad.required_jobs[0].name = "".into(),
            5 => bad.run_number = 0,
            6 => bad.workflow_name = "".into(),
            7 => bad.required_jobs[0].verified_required_steps[0].name = "".into(),
            _ => unreachable!(),
        }
        bad.evidence_digest = compute_evidence_digest(&bad).unwrap();
        assert_eq!(
            verify_ci_evidence_str(&serde_json::to_string(&bad).unwrap()),
            Err(CiError::EvidenceIntegrityError),
            "case {index}"
        );
    }
}

#[test]
fn p3c2b_rejects_non_json_media_type_with_json_prefix() {
    let mut map = happy_transport_map();
    let repo_url = format!("{GITHUB_API_ORIGIN}/repos/{REPO_NAME}");
    let mut response = map.remove(&repo_url).unwrap().unwrap();
    response
        .headers
        .insert("content-type".into(), "application/jsonp".into());
    map.insert(repo_url, Ok(response));
    assert_eq!(
        observe_github_ci(
            &MockTransport::new(map),
            &base_request(),
            &CiEvidenceLimits::default()
        ),
        Err(CiError::ApiProtocolViolation)
    );
}

// P3-C.2C: pinning a run isolates workflow-qualifier validation to that run,
// while retaining complete collection validation and the actual sibling count.
fn p3c2c_bundle_with_sibling(ref_part: &str, sibling_first: bool) -> Value {
    let mut bundle = happy_bundle_json();
    let mut sibling = bundle["run_response"].clone();
    sibling["id"] = json!(RUN_ID + 1);
    sibling["path"] = json!(format!("{WORKFLOW_PATH}@{ref_part}"));
    sibling["url"] = json!(format!(
        "{GITHUB_API_ORIGIN}/repos/{REPO_NAME}/actions/runs/{}",
        RUN_ID + 1
    ));
    sibling["html_url"] = json!(format!(
        "https://github.com/{REPO_NAME}/actions/runs/{}",
        RUN_ID + 1
    ));
    let runs = bundle["runs_pages"][0]["workflow_runs"]
        .as_array_mut()
        .unwrap();
    if sibling_first {
        runs.insert(0, sibling);
    } else {
        runs.push(sibling);
    }
    bundle["runs_pages"][0]["total_count"] = json!(2);
    bundle
}

#[test]
fn p3c2c_pinned_run_ignores_only_nonselected_workflow_qualifier() {
    let request = base_request();
    let limits = CiEvidenceLimits::default();
    for ref_part in [
        "release@2027",
        "",
        "../main",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        "release/v1.2.3+build.1",
    ] {
        for sibling_first in [false, true] {
            let bundle = p3c2c_bundle_with_sibling(ref_part, sibling_first);
            let live = observe_github_ci(&transport_for_bundle(&bundle), &request, &limits);
            let imported = import_github_ci_bundle(&bundle.to_string(), &request, &limits);
            assert!(
                live.is_ok() && imported.is_ok(),
                "pinned ref {ref_part:?}: live={:?}, import={:?}",
                live.as_ref().err(),
                imported.as_ref().err(),
            );
            let live = live.unwrap();
            let imported = imported.unwrap();
            assert_eq!(live.status, CiEvidenceStatus::ObservedCiPass);
            assert_eq!(imported.status, CiEvidenceStatus::Unverified);
            assert_eq!(live.run_id, RUN_ID);
            assert_eq!(imported.run_id, RUN_ID);
            assert_eq!(live.sibling_runs_for_sha_and_workflow, 2);
            assert_eq!(imported.sibling_runs_for_sha_and_workflow, 2);
        }
    }
}

#[test]
fn p3c2c_unpinned_and_selected_invalid_qualifiers_still_fail_closed() {
    let mut unpinned = base_request();
    unpinned.expected_run_id = None;
    for (ref_part, expected) in [
        ("release@2027", CiError::WorkflowMismatch),
        ("", CiError::WorkflowMismatch),
        ("../main", CiError::WorkflowMismatch),
        (
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            CiError::CommitMismatch,
        ),
        ("release/v1.2.3+build.1", CiError::AmbiguousRuns),
    ] {
        let bundle = p3c2c_bundle_with_sibling(ref_part, false);
        assert_both_bundle_paths(&bundle, &unpinned, Some(expected));
    }

    for (ref_part, expected) in [
        ("release@2027", CiError::WorkflowMismatch),
        ("", CiError::WorkflowMismatch),
        ("../main", CiError::WorkflowMismatch),
        (
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            CiError::CommitMismatch,
        ),
    ] {
        // Test every selected-run response separately; no other run may
        // rescue a selected run whose own ref is invalid.
        for endpoint in [
            "listing",
            "run_response",
            "attempt_response",
            "post_jobs_run_response",
        ] {
            let mut bundle = p3c2c_bundle_with_sibling("main", false);
            bundle["post_jobs_run_response"] = bundle["run_response"].clone();
            let path = json!(format!("{WORKFLOW_PATH}@{ref_part}"));
            if endpoint == "listing" {
                bundle["runs_pages"][0]["workflow_runs"][0]["path"] = path;
            } else {
                bundle[endpoint]["path"] = path;
            }
            assert_both_bundle_paths(&bundle, &base_request(), Some(expected));
        }
    }
}

#[test]
fn p3c2c_pinning_preserves_collection_and_identity_guards() {
    let mut missing = base_request();
    missing.expected_run_id = Some(RUN_ID + 2);
    let bundle = p3c2c_bundle_with_sibling("main", false);
    assert_both_bundle_paths(&bundle, &missing, Some(CiError::RunIdMismatch));

    let mut duplicate = bundle.clone();
    duplicate["runs_pages"][0]["workflow_runs"][1]["id"] = json!(RUN_ID);
    assert_both_bundle_paths(
        &duplicate,
        &base_request(),
        Some(CiError::DuplicateEvidence),
    );

    let mut wrong_sha = bundle.clone();
    wrong_sha["runs_pages"][0]["workflow_runs"][1]["head_sha"] =
        json!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
    assert_both_bundle_paths(&wrong_sha, &base_request(), Some(CiError::CommitMismatch));

    let mut wrong_repo = bundle.clone();
    wrong_repo["runs_pages"][0]["workflow_runs"][1]["repository"]["id"] = json!(REPO_ID + 1);
    assert_both_bundle_paths(
        &wrong_repo,
        &base_request(),
        Some(CiError::RepositoryMismatch),
    );

    let mut incomplete = bundle.clone();
    incomplete["runs_pages"][0]["total_count"] = json!(3);
    assert_both_bundle_paths(&incomplete, &base_request(), Some(CiError::PaginationError));

    let mut wrong_workflow = bundle;
    wrong_workflow["runs_pages"][0]["workflow_runs"][0]["workflow_id"] = json!(WORKFLOW_ID + 1);
    assert_both_bundle_paths(
        &wrong_workflow,
        &base_request(),
        Some(CiError::RunIdMismatch),
    );
}

#[test]
fn legacy_ci_contract_rejected_even_with_recomputed_digest() {
    let mut bundle = happy_bundle_json();
    let mut record = import_github_ci_bundle(
        &bundle.to_string(),
        &base_request(),
        &CiEvidenceLimits::default(),
    )
    .unwrap();
    assert_eq!(
        record.contract_id,
        "urn:aivogt:assurance:ci-evidence:github-actions:0.2"
    );
    assert_eq!(record.contract_version, "0.2.0");
    record.contract_id = "urn:vorhem:assurance:ci-evidence:github-actions:0.1".to_owned();
    record.contract_version = "0.1.0".to_owned();
    record.evidence_digest = aivogt_ci_github::model::compute_evidence_digest(&record).unwrap();
    assert!(verify_ci_evidence_str(&serde_json::to_string(&record).unwrap()).is_err());
    bundle["bundle_version"] = "0.1.0".into();
    assert!(import_github_ci_bundle(
        &bundle.to_string(),
        &base_request(),
        &CiEvidenceLimits::default()
    )
    .is_err());
}
