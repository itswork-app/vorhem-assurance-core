# Source-pinned reusable GitHub Action (P3-D candidate)

**Unreleased, opt-in Linux x86_64 preview.** This composite [Action](../action.yml) is a small integration wrapper, not another rule engine, not a hosted scanner, not the CI-evidence sidecar, and not an independent certification. The action's tool pin is the reviewed public Core/CLI source commit `a7b90e8cab4b1c007494d0f2b06a9925e949a31b` (tree `a61e2b9dbdb55e5e3e5a7ac84bdae3689cafe4c3`, version `0.1.0-alpha.28`); the action and its tool can be independently pinned. This wrapper does not accept a binary, arbitrary tool repo, ref, dependency list or shell fragment from callers.

The canonical fetch repository is now `itswork-app/aivogt-assurance-core`. The unchanged historical tool pin still builds `vorhem-assurance`; the current AivoGT candidate builds `aivogt-assurance`. Never rename the expected binary of the pinned tool without reviewing a new source pin.

## Consumer setup

Review [the inert consumer workflow](../examples/ci/github-action-consumer.yml). Replace the placeholder with the full immutable commit containing the reviewed Action and scripts; no tag is yet published. Copy the workflow only after review. On a trusted Linux x86_64 runner with Bash, Python 3.9+, Git, Rustup, normal system build tools and outbound access to the public verifier repository, Rust toolchain and registry, checkout the intended revision in a separate ordinary independent directory, in detached HEAD mode. An app does not link Assurance into its runtime. Do not run unreviewed PR versions of the Action or workflow, and never use `pull_request_target` to execute untrusted PR code. Use minimal contents:read permissions and no privileged job or secrets. The illustrative workflow is manual; the caller remains responsible for approved event, workflow identity, permissions and timeout.

| Input | Contract |
| --- | --- |
| `target-path` | Workspace-relative canonical checkout path; no traversal or symlink alias; ordinary .git directory, no bare/linked worktree. |
| `target-sha` | Exact 40 lowercase hex SHA-1; detached HEAD must match before and after assessment. Moving refs and mixed/abbreviated hashes fail closed. |
| `repository-label` | Bounded owner/repository label; user-supplied, not proof of ownership. |

The trusted Action reads a bounded detached HEAD before invoking target-aware Git; the actual verifier retains its own stronger local repository layout/config/inventory checks. Preparation runs in private unique runner scratch outside the consumer workspace, with a second private Cargo working directory under canonical Linux `/tmp`. It fetches the fixed public source SHA, checks the commit/tree/clean checkout, installs pinned Rust 1.101.0 into isolated homes, fetches locked dependencies, builds offline, verifies the exact executable version and runs the existing CLI scan, verify-report, expected-subject check and verify-source. It rechecks the detached checkout. Target code, workflows, build script and dependencies are not executed. The public tool build is **not** offline (initial fetch/toolchain/registry); the target assessment is offline. Ambient tokens, Git selectors and build overrides are not forwarded to the isolated build. Cargo's working directory is independent of the runner scratch ancestry: both locked fetch and offline build use the absolute pinned manifest from that private directory. The preflight refuses either Cargo config filename, a nonordinary .cargo ancestor, noncanonical/nonprivate context, or config in the isolated CARGO_HOME; it does not parse these files. If /tmp or its ancestors contain Cargo configuration the Action fails closed rather than silently honoring it. A future source pin requiring source-local Cargo config needs separate review; the current pin needs none. The trusted runner PATH, standard proxy/CA settings are permitted for public network access. The offline scan does not receive proxy or token variables. No credentials or reports are uploaded by the Action.

## Outcomes and limitations

The gate prints only fixed exit-stage information, not report contents, raw errors, paths or secrets. Valid adverse or limited evidence is not success. Report or source mismatch, failed preparation, invalid arguments, stale checkout and missing report all fail closed. Scan exits 0/1/3 retain their meanings in the [CLI contract](cli-contract.md); report verification must exit 0 and source verification must exit 0 to admit a static gate pass. Integrity/usage errors take precedence over adverse verdicts; only all checks passing enables exit 0. No report is implicitly published or persisted: private runner scratch and Cargo working directories are removed on ordinary exit, including error. Abrupt runner termination may prevent cleanup; use disposable trusted runners. Reproduce via the local CLI for detailed findings, and review reports for sensitive paths before sharing.

The caller's installed Git, PATH, system toolchain/bootstrap, registry and official pinned public code are trusted. This is not a sandbox against hostile runners, malicious prior jobs, concurrent metadata mutation or executable hooks injected by a privileged caller. The tool source pin is not a release signature; source-build output hashes depend on build environment. It does not run hosted workflow tests, attest to the reviewer's honesty, verify CI evidence origin or establish whole-software correctness. This action checks static source only; use the independent [CI observation adapter](external-github-ci-evidence.md) separately for its limited claims, and actual project runtime tests separately.

## Reproduction

From a clean exact public verifier checkout (SHA above) build `target/debug/vorhem-assurance` via `cargo fetch --locked && cargo build --workspace --locked --offline`. Then from the reviewed Action checkout:

```sh
python3 examples/ci/action-smoke-test.py --verifier /absolute/path/to/verifier/target/debug/vorhem-assurance
# Also exercise actual public source fetch, toolchain install, locked build and gate:
python3 examples/ci/action-smoke-test.py --verifier /absolute/path/to/verifier/target/debug/vorhem-assurance --full-action
```

The full-action test uses a benign ancestor Cargo build.target setting above the synthetic RUNNER_TEMP to prove the fixed entrypoint works independently of that setting. The focused `--cargo-context-only` check exercises the same guard with clean and invalid filesystem layouts without dependency downloads. The test fixture uses no real consumer data or secrets. The repository CI's separate action-candidate job invokes the actual composite Action on a synthetic detached checkout once its candidate commit is pushed; as with existing candidate Rust tests, this dedicated ordinary PR/push job runs candidate code with read-only permissions and without secrets, not against consumer files. The local harness verifies the underlying scripts and negative paths; it is not proof of hosted Action behavior. Report hosted exact-head job outcomes separately.

## First public alpha gate

See [release policy](release-policy.md). Required before the maintainer authorizes a first tag: exact source, pinned build, verified CI (including action-candidate), independent review, actual supported-environment dogfood, documented limits and changelog, rights/dependency notices and distribution method, artifact hashes if publishing binaries, release/rollback plan. Prior public dogfood and synthetic scenarios are bounded; direct official-API live CLI observation remains NOT RUN successfully in the agent environment (transport failed closed). Do not label this candidate beta, stable, a published Action or an ISO certification. No tag, binary upload or new package is created here.
