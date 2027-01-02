# GitHub Actions read-only CI evidence boundary (contract 0.2.0, unreleased candidate)

Historical P3-C.2 baseline: Base `b3d774ce0869f7b9741dc798c8962f58aa439fe5` (`main`). Contract ID `urn:vorhem:assurance:ci-evidence:github-actions:0.1`, version `0.1.0`. Implemented in the separate workspace crate `aivogt-ci-github` and exposed via sidecar CLI subcommands on `aivogt-assurance`. No changes to `aivogt-assurance-core` rules, verdicts, rule pack (`0.1.16`), report schema (`0.18.0`), or third-party dependencies. No SaaS, no hosted service, and no target code execution.

## Architectural boundary and non-claims

- **Separate from deterministic Core:** GitHub Actions API observation and imported CI JSON bundles are isolated in `crates/aivogt-ci-github`. Deterministic Core (`aivogt-assurance-core`) remains strictly offline and untouched; emitted CI evidence always records `core_verdict_impact: "NONE"`.
- **Green CI is not whole-software correctness proof:** Every emitted record carries `software_correctness_claim: "NONE"` and explicit `non_claims`. A green GitHub Actions run records only what the GitHub API reported for the exact workflow, run, attempt, and verified jobs/steps at observation time. It does not prove absence of defects, test adequacy, complete coverage, runner integrity, secret hygiene, or compliance.
- **Live API observation vs. unauthenticated imported JSON:**
  - `observe-github-ci` talks directly to `https://api.github.com` over HTTPS (`GET` only, `--max-redirs 0`). When every verification check passes, it emits `evidence_origin: "GITHUB_API_LIVE_OBSERVATION"`, `transport_trust: "DIRECT_HTTPS_OFFICIAL_GITHUB_API"`, `api_observation_proof: "OBSERVED_FROM_GITHUB_API"`, `authority: "CI_OBSERVATION_ONLY"`, and `status: "OBSERVED_CI_PASS"` (exit `0`).
  - `import-github-ci` ingests a caller-supplied local JSON bundle. Even when every internal repo/SHA/workflow/run/attempt/job/step/pagination check passes, local JSON cannot prove GitHub API origin. It always emits `evidence_origin: "IMPORTED_UNAUTHENTICATED_JSON"`, `transport_trust: "UNAUTHENTICATED_LOCAL_JSON"`, `api_observation_proof: "UNVERIFIED"`, `authority: "UNAUTHENTICATED_IMPORT_ONLY"`, `auth_mode: "NONE_LOCAL_IMPORT"`, `status: "UNVERIFIED"`, and exits `3` (never `0`).

## CLI commands

```sh
# 1. Live read-only observation against official GitHub REST API (public by default)
aivogt-assurance observe-github-ci \
  --repository OWNER/REPO \
  [--repo-id UINT] \
  --commit FULL_40_CHAR_LOWERCASE_SHA1 \
  --workflow .github/workflows/FILE.yml \
  [--workflow-id UINT] \
  [--run-id UINT] \
  [--attempt UINT] \
  --require-job JOB_NAME [--require-job ...] \
  [--require-step JOB_NAME::STEP_NAME ...] \
  [--allow-private] \
  [--token-env ENV_VAR_NAME]

# 2. Unauthenticated local JSON bundle import (always UNVERIFIED / exit 3 at best)
aivogt-assurance import-github-ci \
  --bundle FILE \
  --repository OWNER/REPO \
  [--repo-id UINT] \
  --commit FULL_40_CHAR_LOWERCASE_SHA1 \
  --workflow .github/workflows/FILE.yml \
  [--workflow-id UINT] \
  [--run-id UINT] \
  [--attempt UINT] \
  --require-job JOB_NAME [--require-job ...] \
  [--require-step JOB_NAME::STEP_NAME ...] \
  [--allow-private]

# 3. Verify serialized CI evidence artifact integrity and origin invariants
aivogt-assurance verify-ci-evidence --evidence FILE
```

## Verification rules (fail closed)

All inputs and responses are parsed with strict JSON rules (UTF-8, no duplicate keys, no floating-point numbers, max depth 32, bounded byte caps). Any missing field, mismatch, duplicate, manipulation, or API failure fails closed with no pass record on stdout and a fixed error token on stderr.

1. **Repository identity & private-access gate:** Queries `GET /repos/{owner}/{repo}`. Verifies canonical `full_name` (case-insensitive match to `--repository`), positive `id` (and exact match to `--repo-id` when supplied), and consistency between `private` and `visibility`. Private repositories fail closed (`CI_EVIDENCE_PRIVATE_ACCESS_DENIED`, exit `4`) unless `--allow-private` is explicitly passed. Ambient `GITHUB_TOKEN`/`GH_TOKEN` environment variables are ignored unless explicitly named via `--token-env`.
2. **Exact commit SHA & same-repository binding:** Requires a 40-character lowercase SHA-1. Every run returned by `/actions/runs?head_sha={sha}` and every job in the attempt must match exact `head_sha`. The target run's `repository.id`, `repository.full_name`, `head_repository.id`, `url`, and `html_url`, plus every job's `run_url`, must bind to the verified repository and run ID. Cross-repository fork-origin runs fail closed in this conservative profile.
3. **Workflow, run ID & rerun attempt binding:** Verifies exact workflow path (bare `.github/workflows/*.yml|*.yaml` or safely normalized ref-qualified `.github/workflows/*.yml@<ref>` with strict Git ref validation, rejecting empty/double-`@`/traversal/cross-repo/unsafe-segment refs, conflicting nonempty refs across listing, initial detail, attempt detail and final detail (a bare path never erases a prior ref assertion), or 40-char hex SHA refs that differ from `--commit`) and optional `--workflow-id`. The ref suffix is evidence data only; valid Git ref characters such as `+` and non-ASCII text are accepted within the bounded single-@-delimiter contract. During unpinned discovery, a malformed qualifier on the requested bare workflow fails closed rather than disappearing before ambiguity checks. With an explicit `--run-id`, only the selected run’s qualifier is validated; matching nonselected siblings still count toward the reported sibling count, and full pagination, duplicate-ID, repository and SHA validation remain mandatory for the collection. All descriptions of the selected run remain strictly bound. Emitted `workflow_path` always stores the canonical bare workflow path. Listing and detail must bind the selected repository, head repository, commit, workflow, run URL/ID and event. An explicitly pinned attempt is checked against the latest attempt before evaluating that attempt’s CI outcome. If `--run-id` is omitted, fails closed when 0 runs match (`CI_EVIDENCE_NO_MATCHING_RUN`) or more than 1 run matches (`CI_EVIDENCE_AMBIGUOUS_RUNS`). Always reads the latest run record (`GET .../actions/runs/{run_id}`) before and **again after** reading all paginated jobs (`.../attempts/{attempt}/jobs`):
   - Pre-jobs latest run, attempt detail, and post-jobs latest run must all independently satisfy `status == "completed"` and `conclusion == "success"` with identical status/conclusion (contradictory run vs. attempt or completed-failure listing entries fail closed).
   - Stale, downgraded, or superseded attempts (`requested_attempt != latest.run_attempt`, `latest.run_attempt < listed.run_attempt`, or `post_jobs.run_attempt != target_attempt` due to a race rerun started during jobs fetch) fail closed (`CI_EVIDENCE_ATTEMPT_MISMATCH`).
   - Every job must match exact `run_id` and exact `run_attempt` (mixed-attempt partial re-runs fail closed). Clean latest reruns (`run_attempt > 1`) are recorded with `is_rerun: true`.
4. **Pagination verification:** Follows RFC 8288 `Link: <...>; rel="next"` headers strictly on `https://api.github.com` matching the exact canonical `/repos/{owner}/{repo}/...` or `/repositories/{id}/...` endpoint suffix and strictly increasing `page=N` query parameter, preserving the explicitly requested `per_page` and expected head-SHA filter (no extra filter for job pages). Duplicate relation parameters or query fields are rejected. Fails closed on malformed/duplicate `Link` headers, non-official hosts, cross-repo links, non-monotonic pages, changing `total_count` across pages, truncated collections (`observed != total_count`), duplicate run/job IDs across pages, or exceeding page/item/byte caps (default: 20 pages, 100 per page, 2,000 items, 4 MiB/response, 16 MiB aggregate).
5. **Status, conclusion, required jobs & steps:** At least one `--require-job` is mandatory; every `--require-step JOB::STEP` must reference a required job. Run status must be `completed` and conclusion `success`. Every required job and required step must appear **exactly once** (no missing entries, no duplicate job names/IDs, no duplicate step names/numbers) with `status == "completed"` and `conclusion == "success"`. `skipped`, `cancelled`, `failure`, `timed_out`, `action_required`, `neutral`, `stale`, `startup_failure`, or unknown conclusions fail closed (exit `1`). Any `queued`, `in_progress`, `waiting`, `requested`, `pending`, or null conclusion fails closed (exit `3`, empty stdout). Non-required jobs in the same attempt also fail closed if pending or failed/cancelled; skipped non-required jobs are counted in `skipped_non_required_jobs`.
6. **Evidence integrity (`verify-ci-evidence`):** Re-validates strict JSON, contract fields, required `non_claims`, origin/status invariants (rejecting forged `IMPORTED_UNAUTHENTICATED_JSON` + `OBSERVED_CI_PASS` even if rehashed), and deterministic `sha-256+jcs-projection-v1` `evidence_digest`. Impossible run numbers, pagination counters, sibling/job counts, or blank workflow/job/step names are rejected even when the input digest is recomputed. This remains structural/integrity verification, not authentication of a report’s author or API origin.

## Imported unauthenticated JSON bundle shape

`import-github-ci --bundle FILE` accepts a bounded regular UTF-8 JSON file (Unix `O_NOFOLLOW | O_NONBLOCK`, max 16 MiB) with exact fields (`deny_unknown_fields`):

```json
{
  "bundle_version": "0.2.0",
  "source_declaration": "unauthenticated-exported-github-api-json",
  "repository_response": { },
  "runs_pages": [ { "page": 1, "total_count": 1, "workflow_runs": [ ] } ],
  "run_response": { },
  "attempt_response": { },
  "jobs_pages": [ { "page": 1, "total_count": 2, "jobs": [ ] } ],
  "post_jobs_run_response": { }
}
```
(`post_jobs_run_response` is optional in imported bundles; when present, it is validated identically to the live post-jobs latest-run re-fetch.)

## Transport security and token hygiene

- Live transport uses isolated system `curl` (`env_clear()` + trusted `PATH` + `LC_ALL=C`, `--disable`, `--no-netrc`, `--proto =https`, `--max-redirs 0`, `--connect-timeout`, `--max-time`, `--config -`) with Unix process-group cleanup and strict response byte/time caps. Non-Unix live transport fails closed.
- Optional `--token-env VAR` reads a validated Bearer token (no CR/LF/quotes/backslash/whitespace) and passes `Authorization: Bearer ...` only over stdin pipe (`curl -K -`), never in argv, never on disk, and never in reports or stderr. A defensive pre-emit guard (`CI_EVIDENCE_SECRET_LEAK_PREVENTED`) suppresses output if the token ever appears in serialized output.

## Exit codes

| Code | `observe-github-ci` | `import-github-ci` | `verify-ci-evidence` |
|---|---|---|---|
| `0` | Live official GitHub API observation passed all checks (`OBSERVED_CI_PASS`) | Never used | Valid `GITHUB_API_LIVE_OBSERVATION` artifact (integrity/structure only) |
| `1` | Adverse CI outcome (`failure`, `cancelled`, `skipped`, `timed_out`, missing required job/step) | Adverse CI outcome in imported bundle | Never used |
| `2` | Invalid CLI args, invalid token policy, unsupported platform | Invalid CLI args, unreadable/symlinked/oversized bundle | Invalid CLI args or unreadable file |
| `3` | Pending/in-progress CI or API/network/rate-limit/timeout/limit failure (no stdout record) | Admitted internally-matching unauthenticated import (`UNVERIFIED`), OR pending bundle (no stdout record) | Valid `IMPORTED_UNAUTHENTICATED_JSON` artifact (`UNVERIFIED`, integrity/structure only) |
| `4` | Mismatch, stale SHA/attempt, duplicate, pagination/protocol tamper, redirect, private repo denied, leak prevented | Same fail-closed mismatch/duplicate/tamper/private-denied rejections | Invalid, tampered, or contradictory CI evidence |

## Trust assumptions, snapshot boundary, and open limitations

- **Snapshot boundary (non-atomic GitHub REST API):** GitHub Actions REST API does not provide an atomic multi-endpoint snapshot across repository, runs list, run detail, attempt detail, and paginated jobs. Re-fetching `GET /repos/{owner}/{repo}/actions/runs/{run_id}` after all jobs finish reading detects reruns or status regressions that occur during observation and bounds the claim to the final post-jobs run snapshot (`observed_at` is recorded after that final read). A rerun initiated *after* that final read completes is outside the snapshot boundary and requires a fresh observation.
- Live observation trusts the local system `curl` binary, OS TLS CA store, DNS/network path to `api.github.com`, and GitHub's REST API honesty. It does not perform cryptographic provenance signing, Sigstore/SLSA attestation verification, or log inspection.
- Non-required step failures hidden by `continue-on-error: true` are not detected unless listed via `--require-step`.
- Linux x86_64 is the tested platform; Windows/macOS live transport and independent maintainer review remain open.

Current alpha.30 contract: `urn:aivogt:assurance:ci-evidence:github-actions:0.2`, version `0.2.0`. Historical 0.1 bundles and records are rejected rather than relabeled; recollect or re-import trusted original data under the current contract. Independent sidecar semantics otherwise unchanged. Third-party zizmor IDs are unchanged.
