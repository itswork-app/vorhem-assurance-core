# Developer quickstart — offline candidate (P3-B)

This is a source-build preview for Linux, not a released package, hosted service or security certification. The public workspace contains the Rust library, CLI, versioned report schema, and advisory adapter. A consumer repository does not link the Rust library into its application, modify its runtime, or send code to a service. A developer, CI job, or AI executor may run the same verifier as an independent read-only step.

## Current AivoGT candidate build

After a maintainer approves an immutable alpha.29 source SHA, use a clean separate checkout. This is not a released package or an instruction to build arbitrary PR content.

```bash
set -euo pipefail
read -r -p 'Reviewed AivoGT source commit SHA: ' APPROVED_SHA
[[ "$APPROVED_SHA" =~ ^[0-9a-f]{40}$ ]]
git clone https://github.com/itswork-app/aivogt-assurance-core.git aivogt-assurance-core
cd -P aivogt-assurance-core
git checkout --detach "$APPROVED_SHA"
test "$(git rev-parse HEAD)" = "$APPROVED_SHA"
rustup toolchain install 1.101.0 --profile minimal --component rustfmt --component clippy
cargo +1.101.0 fetch --locked
cargo +1.101.0 build --workspace --locked --offline
target/debug/aivogt-assurance version
```

The historical reference below remains pinned to its original executable and evidence. Do not mix it with the new CLI until its verifier pin and fixtures are reviewed together.

## 1. Build the known historical candidate

The current unreleased AivoGT workspace builds `aivogt-assurance`. This replayable historical quickstart deliberately pins alpha.27; that immutable source still builds `vorhem-assurance`. Its build and reference smoke workflow must continue using that historical executable until a separately reviewed pin update.

Use a clean, trusted Linux environment, installed Git, Rustup, and a normal independent Git checkout. Run the shell blocks in order within a fresh dedicated Bash shell (not your everyday interactive shell): the first block enables strict failure handling, so a failed preparation command stops the shell. Do not resume later blocks after a failed build. The caller's Git executable/PATH and certain local Git configuration are trusted; this is not an OS sandbox. Windows runtime is not supported by this candidate; macOS runtime evidence is open. Use Linux/WSL in a separately trusted environment rather than treating Windows support as proven.

```bash
set -euo pipefail
git clone https://github.com/itswork-app/aivogt-assurance-core.git assurance-core
cd -P assurance-core
git checkout --detach 1a9056c142fabf2dedc7095a2557b2ee7cdf5973
test "$(git rev-parse HEAD)" = 1a9056c142fabf2dedc7095a2557b2ee7cdf5973
rustup toolchain install 1.101.0 --profile minimal --component rustfmt --component clippy
test ! -e target && test ! -L target || exit 1
export CARGO_TARGET_DIR="$PWD/target"
cargo +1.101.0 fetch --locked
cargo +1.101.0 build --workspace --locked --offline
VA="$CARGO_TARGET_DIR/debug/vorhem-assurance"
"$VA" version
```

The initial clone and dependency fetch require network access. Review dependency/source trust before building; the assessment itself is offline. No package-manager release is promised. Do not substitute a mutable branch or treat a build of a different revision as the pinned candidate.

## 2. Assess an exact commit, not the working tree

Use a normal local independent clone of an authorized repository. Replace the illustrative target and label below. The label is caller-supplied, not authenticated repository ownership. Do not execute the target's build scripts, workflows or dependencies as part of this static scan.

```bash
test -x "$VA"
TARGET=/absolute/path/to/authorized-repo
EXPECTED_SHA="$(git -C "$TARGET" rev-parse --verify HEAD^{commit})"
OUT="$(mktemp -d)"
chmod 700 "$OUT"
SCAN_RC=0
"$VA" scan --repo "$TARGET" --commit "$EXPECTED_SHA" --repository example-org/example-repo > "$OUT/report.json" || SCAN_RC=$?
printf 'scan exit=%s\n' "$SCAN_RC"
case "$SCAN_RC" in
  0|1|3) test -s "$OUT/report.json" ;;
  *) exit "$SCAN_RC" ;;
esac
```

The CLI accepts a full lowercase immutable SHA; no branch/tag abbreviations. Reports can contain sensitive repository paths. Store reports outside untrusted target files and review before sharing. A shell redirect can overwrite an existing file, hence use a new private output directory. If no report was emitted, diagnose the error instead of interpreting the empty file.

For a human-readable copy, run the same scan against the same commit using `--format markdown` and a separate output path. Treat repository-influenced Markdown as untrusted; review or sanitize it before rendering in an unsafe viewer.

```bash
MD_RC=0
"$VA" scan --repo "$TARGET" --commit "$EXPECTED_SHA" --repository example-org/example-repo --format markdown > "$OUT/report.md" || MD_RC=$?
printf 'markdown scan exit=%s\n' "$MD_RC"
```

## 3. Validate evidence and gate the intended revision

Run these independently, retaining every exit code; a valid adverse or incomplete report does not become a pass after validation.

```bash
REPORT_RC=0
"$VA" verify-report --report "$OUT/report.json" || REPORT_RC=$?
SOURCE_RC=0
"$VA" verify-source --repo "$TARGET" --report "$OUT/report.json" || SOURCE_RC=$?
printf 'report=%s source=%s scan=%s\n' "$REPORT_RC" "$SOURCE_RC" "$SCAN_RC"
```

If report validation succeeds (otherwise stop), compare the report's subject against the **expected** commit, not just the report itself (a stale but otherwise valid report may pass source verification):

```bash
test "$REPORT_RC" -eq 0
python3 - "$OUT/report.json" "$EXPECTED_SHA" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as f:
    report = json.load(f)
if report["subject"]["commit_sha"] != sys.argv[2]:
    raise SystemExit("wrong subject revision")
PY
```

For a strict local static gate, require scan 0, verify-report 0, verify-source 0, and the expected-subject comparison to succeed. Other results block the gate; report the actual reason. For an automated shell gate, use the exit-aware reference below rather than treating these exploratory printed status codes as approval. See [CI example](../examples/ci/github-actions-reference.yml) for an executable shell sequence under a manually started GitHub workflow. It is an inert template, not an installed/published Action or hosted CI execution proof. It performs no report upload or release deployment.

| Exit | Scan meaning |
|---|---|
| 0 | Completed, no adverse verdict in the supported static profile. Not a runtime or security guarantee. |
| 1 | Completed with adverse rule result; inspect findings. |
| 2 | Arguments, unsupported platform or I/O error. |
| 3 | Incomplete/limited; missing or unverifiable evidence cannot authorize a pass. |
| 4 | Invalid output/report or source mismatch, as applicable. |

`verify-report` exit zero establishes structure, semantic consistency and digest integrity only. `verify-source` checks declared evidence against the immutable source but does not independently prove the rule truth or runtime behavior. Report digest is not a signature. The scan cannot establish that CI actually ran, that an AI task met its requirements, or that a release is safe. See [CLI contract](cli-contract.md), [report contract](report-contract.md), and [security limitations](../SECURITY.md).

## 4. Import external evidence (optional)

P3-A admits only the bounded pinned zizmor 1.34.0 SARIF offline profile:

```bash
ADVISORY_RC=0
"$VA" import-zizmor --repo "$TARGET" --commit "$EXPECTED_SHA" --report /absolute/path/to/raw.sarif --provenance /absolute/path/to/provenance.json > "$OUT/zizmor-advisory.json" || ADVISORY_RC=$?
printf 'advisory exit=%s\n' "$ADVISORY_RC"
```

The admitted record is intentionally exit **3**, UNVERIFIED and ADVISORY_ONLY even when declared content hashes match. The adapter does not run the scanner. Missing declarations, invalid shape, or mismatch may produce no record. Do not combine advisory status into an authoritative PASS. The [external adapter contract](external-zizmor-advisory.md) contains the exact accepted producer declaration and the invocation/coverage limitations.

## 5. How a developer or AI executor fits this in

1. Freeze the target SHA and acceptance criteria separately. Run the project's ordinary authorized tests in its own environment; the verifier does not execute them.
2. Run the read-only CLI from a separate trusted tool checkout, independently of the implementation agent.
3. Bind findings and coverage to the exact commit, report digest and approved criteria; distinguish observed, declared, synthetic, missing and NOT RUN evidence.
4. Fix only demonstrated defects. Repeat on the new SHA; never reuse a prior SHA's success to authorize a newer one.
5. A human maintainer owns merge and release. No source, credentials, raw reports, or private evidence must leave the consumer's control without authorization.

Future interfaces (not released): the existing Rust crate is an internal library candidate, not a supported SDK. A versioned CLI/JSON integration is the first portable interface. A source-pinned reusable [GitHub Action preview](github-action-preview.md) is available in the unreleased P3-D candidate; SDK/API and MCP remain future reviewed work. Other languages can invoke the CLI and consume validated JSON without copying the core into an application. All official Core/CLI/schema/adapters/docs/SDK work stays in this Rust monorepo; consuming products retain their own repositories and runtime lifecycles.

## 6. Reproduce the reference smoke test

Stay in the Bash shell from section 1. Obtain the full SHA of a maintainer-approved commit containing this quickstart, the smoke harness, and its workflow reference. Use that SHA as the fixture pin. The verifier and the reference fixtures are separate checkouts, so the fixtures never need a build.

```bash
read -r -p 'Approved reference fixtures commit SHA: ' FIXTURE_SHA
[[ "$FIXTURE_SHA" =~ ^[0-9a-f]{40}$ ]]
git clone --no-checkout https://github.com/itswork-app/aivogt-assurance-core.git ../assurance-reference
git -C ../assurance-reference checkout --detach "$FIXTURE_SHA"
test "$(git -C ../assurance-reference rev-parse HEAD)" = "$FIXTURE_SHA"
python3 ../assurance-reference/examples/ci/smoke-test.py --fixture-sha "$FIXTURE_SHA" --verifier "$VA"
```

The Python 3 harness checks both checkout revisions and worktrees and passes the same absolute verifier path to every CLI case and to the reference workflow's actual gating shell. Use the binary produced by the fresh build in section 1. The harness checks the path, source checkout and version output. Record the binary SHA-256 separately for evidence.

The harness uses disposable synthetic local repositories and covers clean, adverse, stale, tampered, missing-commit and dirty-worktree cases, plus fail-closed preparation. It runs locally with the Python standard library. See [P3-B evidence](engineering/p3b-quickstart-evidence.md) for the test boundary.

See [release stages and gates](release-policy.md).
