# P3-C.2 — GitHub Actions read-only CI evidence boundary

Base `b3d774ce0869f7b9741dc798c8962f58aa439fe5` (`main`). Branch `feat/p3c2-ci-evidence-boundary`. Separate workspace crate `vorhem-ci-github` (contract `urn:vorhem:assurance:ci-evidence:github-actions:0.1`, version `0.1.0`, unreleased candidate) and sidecar CLI subcommands (`observe-github-ci`, `import-github-ci`, `verify-ci-evidence`) on `vorhem-assurance`.

Zero changes to `crates/vorhem-assurance-core/` or `schemas/` (`git diff crates/vorhem-assurance-core/ schemas/` = 0 lines). Core package candidate (`0.1.0-alpha.28`), report schema (`0.18.0`), rule pack (`0.1.16`), and all deterministic rule verdicts are unchanged. Zero new third-party dependencies added (`Cargo.lock` adds only the local workspace package `vorhem-ci-github` referencing existing locked crates). No target code execution, no tokens in reports, no unauthorized private access, and no SaaS.

## Scope decisions

- **Separate boundary:** Implemented outside `vorhem-assurance-core` so the deterministic offline Core remains free of network/provider code.
- **Official GitHub REST API read-only verification:** Verifies canonical repository ID and `full_name`, `private`/`visibility` gate, exact 40-char lowercase `head_sha`, exact workflow path/ID, unique `run_id`, `run_attempt` checked against the authoritative latest run attempt (detecting stale/downgraded reruns and mixed-attempt jobs), required jobs and required steps (`completed` + `success`, unique occurrence), and strict RFC 8288 `Link` pagination (`https://api.github.com` origin, canonical `/repos/{owner}/{repo}` or `/repositories/{id}` path, monotonic `page=N`, stable `total_count`, `observed == total_count`, no duplicate IDs).
- **Explicit provenance separation:** Live API observation emits `evidence_origin: "GITHUB_API_LIVE_OBSERVATION"` and `status: "OBSERVED_CI_PASS"` (exit `0`), whereas unauthenticated local JSON import (`import-github-ci`) runs the identical structural/binding checks but always emits `evidence_origin: "IMPORTED_UNAUTHENTICATED_JSON"`, `api_observation_proof: "UNVERIFIED"`, and `status: "UNVERIFIED"` (exit `3`, never `0`). `verify-ci-evidence` enforces JCS digest integrity and rejects contradictory origin/status pairs even if rehashed.
- **No correctness overclaim:** Every emitted record includes `core_verdict_impact: "NONE"`, `software_correctness_claim: "NONE"`, and explicit `non_claims` stating green CI does not prove whole-software correctness.
- **Transport & token hygiene:** Live transport invokes system `curl` with `env_clear()`, trusted `PATH`, `LC_ALL=C`, `--disable`, `--no-netrc`, `--proto =https`, `--max-redirs 0`, bounded stdout/time caps, and Unix process-group cleanup. Public unauthenticated read-only by default; ambient `GITHUB_TOKEN`/`GH_TOKEN` ignored; private repositories denied unless `--allow-private` is explicitly passed; optional `--token-env VAR` passed only via stdin pipe (`curl -K -`) with a defensive output leak guard.

## Actual offline validation (2027-01-02, Linux x86_64)

Environment: Linux x86_64 (WSL2 Ubuntu), pinned Rust `1.101.0` (`rustc 1.101.0 (4fe83d837 2026-12-22)`, `cargo 1.101.0 (6b5fa4792 2026-12-16)`), `cargo-deny 0.22.3`, `curl 8.5.0`.

- `cargo fmt --all -- --check`: `PASS` (exit `0`)
- `cargo test --workspace --locked --offline`: `PASS_UNIT` / `PASS_FIXTURE` (exit `0`; **215 passed, 0 failed, 0 ignored** across 25 test targets, including 203 untouched Core/CLI regression tests + 9 adversarial `vorhem-ci-github` integration tests + 3 `github_ci_cli` CLI E2E tests)
- `cargo build --workspace --locked --offline`: `PASS` (exit `0`)
- `cargo clippy --workspace --all-targets --locked --offline -- -D warnings`: `PASS` (exit `0`)
- `cargo deny --locked check advisories licenses sources`: `PASS` (`advisories ok, licenses ok, sources ok`, exit `0`)
- `git diff crates/vorhem-assurance-core/ schemas/`: 0 lines changed
- `git diff --check`: `PASS` (verified before commit)

Adversarial fixture coverage (`crates/vorhem-ci-github/tests/ci_boundary_adversarial.rs` and `crates/vorhem-assurance-cli/tests/github_ci_cli.rs`) exercises:
- Multi-page live pagination (`/repositories/{id}/...` and `/repos/{owner}/{repo}/...`) vs. unauthenticated imported JSON distinction and forged origin/status rejection.
- Stale/wrong SHA (no runs, older run SHA, stale job SHA, invalid SHA format).
- Different repository & fork spoofing (`--repo-id` mismatch, foreign `run.repository.id`, fork `head_repository.id`, spliced `job.run_url`).
- Reruns (stale attempt 1 when latest is 2 rejected; clean latest attempt 2 accepted with `is_rerun: true`; mixed-attempt job rejected; downgraded attempt in imported bundle rejected).
- Adverse & incomplete states at run, required job, required step, and non-required job levels (`skipped`, `cancelled`, `failure`, `timed_out`, `neutral`, `startup_failure`, `in_progress`, `queued`, `waiting`).
- Missing data & duplicates (missing required job/step, duplicate job ID, duplicate required job name, duplicate step number, duplicate required step name, duplicate JSON keys, ambiguous multiple runs without `--run-id`, truncated `total_count`).
- Pagination & protocol manipulation (cross-host/cross-repo/non-monotonic/duplicate/malformed `Link` headers, changing `total_count` between pages, non-official URLs rejected before spawning `curl`, HTTP 302 redirect denied, non-JSON `Content-Type` rejected, tampered JSON/digest rejected).
- API failures (HTTP 500, 503, 429, 403 rate-limit, 403 forbidden, 404).
- Private repo gate, token injection rejection, ambient `GITHUB_TOKEN`/`GH_TOKEN` isolation, defensive secret leak prevention, symlinked bundle rejection, and no external command/target execution during `import-github-ci`.

## Actual live public repository CI validation (`PASS_END_TO_END`)

Target: public `itswork-app/vorhem-assurance-core` (`repository_id: 1519774536`, `private: false`) at exact base `main` commit `b3d774ce0869f7b9741dc798c8962f58aa439fe5`, workflow `.github/workflows/ci.yml` (`workflow_id: 475935315`), run `53282799416`, attempt `1`, unauthenticated public GitHub REST API (`https://api.github.com`, `X-GitHub-Api-Version: 2022-11-28`).

- Debug binary `target/debug/vorhem-assurance` SHA-256: `852d6cf2126185e51bc78792dff1f086f5cc8ff64b86eb41cac9254b8814caa0`
- Live positive (explicit IDs + required jobs `oss-foundation`, `core-candidate` + required steps `Verify public foundation files`, `Verify pinned toolchain and locked workspace`):
  - `observe-github-ci` exit `0`, output JSON SHA-256 `641f806580f15e0029398c8116cd97d8f8bc14b9d797f5dac11b7df1d60affd1`, deterministic JCS `evidence_digest: 90b06b6c36dfa6efc3ead7633f2d5069a52e6c2739d3d775de6b7bb17e41dbf4`, 5 official API responses hashed and 5 `X-GitHub-Request-Id` traces recorded, `evidence_origin: GITHUB_API_LIVE_OBSERVATION`, `status: OBSERVED_CI_PASS`, `core_verdict_impact: NONE`, `software_correctness_claim: NONE`.
  - `verify-ci-evidence` exit `0` (`VALID_CI_EVIDENCE`).
- Live positive (auto-discovery without `--run-id`/`--attempt`): `observe-github-ci` exit `0`.
- Live negative fail-closed probes against official API:
  - Wrong `--repo-id 999999` -> exit `4` (`CI_EVIDENCE_REPOSITORY_MISMATCH`)
  - Non-existent `--commit 0000...0000` -> exit `4` (`CI_EVIDENCE_NO_MATCHING_RUN`)
  - Wrong `--attempt 2` (latest is `1`) -> exit `4` (`CI_EVIDENCE_ATTEMPT_MISMATCH`)
  - Missing required job `nonexistent-job` -> exit `1` (`CI_EVIDENCE_MISSING_REQUIRED_JOB`)
  - Missing required step `core-candidate::nonexistent-step` -> exit `1` (`CI_EVIDENCE_MISSING_REQUIRED_STEP`)
  - Non-existent public repo -> exit `3` (`CI_EVIDENCE_API_NOT_FOUND`)
  - Transient network blip observed once during probing -> failed closed with exit `3` (`CI_EVIDENCE_API_TRANSPORT_FAILED`), no stdout output.
- Core non-interference check on exact base SHA `b3d774ce0869f7b9741dc798c8962f58aa439fe5`:
  - `vorhem-assurance scan` exit `1` (deterministic static assessment remained adverse despite green CI — demonstrating CI observation never overrides Core rule verdicts), `verify-report` exit `0` (`Completed`), `verify-source` exit `0` (`25 evidence records; 181 tracked paths; 9 file paths; 8 content hashes`).

## Explicit NOT RUN / open limitations

- Live private-repository authenticated API probe: `NOT_RUN` (no private repository or production token used; private gate and token redaction verified via offline fixtures).
- Live multi-page (>100 runs/jobs) public GitHub API pagination probe: `NOT_RUN` on `itswork-app/vorhem-assurance-core` (currently 1 run and 2 jobs at base SHA); multi-page pagination and adversarial `Link` handling verified via offline mock transport and bundle suites.
- Windows and macOS runtime validation: `NOT_RUN` (non-Unix transport fails closed).
- Hosted PR CI, independent human maintainer review, and merge disposition remain pending; no `main` merge, tag, or release performed.
