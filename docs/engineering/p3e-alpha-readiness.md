# P3-E — First public alpha release-readiness candidate

**Not a release or approval.** Starting point: exact public main `7327608117ac023a7703db48813a16a45a20d285`, tree `8f3444b471f2b744fb33679249a34a47b926bae8`, P3-D/P3-D.1, unreleased Core/CLI `0.1.0-alpha.28`. Main push CI [53308761756](https://github.com/itswork-app/vorhem-assurance-core/actions/runs/53308761756) core-candidate, action-candidate, oss-foundation all completed success; previous maintainer-DCO PR #13 reviewed and merged. These are historical exact-main results, not candidate CI.

## Actual independent local audit

- Fresh public Git checkout of that exact SHA/tree, pinned Rust 1.101.0 installed via officially checksummed bootstrap; locked fetch, offline workspace build, fmt, 230/230 Rust tests across 25 suites (0 failed/ignored), strict Clippy PASS. Source-built debug CLI SHA-256 `244c0abab49fc550f3b7942f9812e99492ef726b736a7b6a30c3a124a57a4f59`. Prior P3-D.1 dependency review and cargo-deny PASS on unchanged Cargo/core tree; not claimed as a fresh P3-E deny run.
- Actual self-dogfood on exact main: static scan exit 1, report/source verification 0/0 (structure and source match only), 200 tracked paths, 33 evidence records, 14 rule outcomes: 7 PASS, 3 N/A, 1 FAIL, 3 PARTIAL. Manifest digest `6d6350bf40744ddf00b115152ff4e9aa5318d720aa4472f1b625a3ca190a9c82`. No target mutation. Earlier actual independent public fork dogfood remains separately documented; no private repo/runtime correctness claims.
- Rule 005 absent Dependabot configuration is real. Rule 006 cannot treat a multi-command shell block as a direct literal test declaration; actual hosted tests passed, so this is the intentionally bounded static profile, not proof that tests are absent.
- Rule 008 cannot classify same-checkout local composite reference `uses: ./`; rule 009 treats unsupported action-reference structure as incomplete. All three direct checkout steps actually declare `persist-credentials: false`. Keep the local composite test intact and retain both PARTIAL outcomes, neither falsely pass them nor claim a demonstrated credential leak. Broad local composite/transitive action analysis is outside this release slice.
- Direct CLI observation of exact public main run 53308761756 (attempt 1, three required jobs, two Action steps) failed closed with exit 3, `CI_EVIDENCE_API_TRANSPORT_FAILED`, zero stdout. The connector independently confirmed actual run/repository/workflow identity and success; this is not direct CLI observation. Do not weaken the no-ambient-proxy/token transport boundary to force a pass.

## Narrow hygiene and live-proof preparation

- Candidate adds weekly, capped-to-two open update PRs per ecosystem Dependabot config for Cargo and GitHub Actions. It does not grant auto-merge or auto-approval; maintainers still review security, license and tests. Actual Dependabot operation is NOT RUN; merging the config can cause automated update PR creation.
- Split the **existing** Cargo test command into a separate literal CI step without reducing any tests or build/lint coverage. Preserve the actual composite Action invocation and all permissions. No Rust/rule/manifest/lock/schema/dependency change.
- Local candidate fixture commit (not a signed or public contribution) `8e63966dadc0e9b55c1d1b455ce1cb6f3e3d604b`, tree `abb5c5e91d588aa8b7642dbb457a93bd6c19d2b4`, scanned before evidence/changelog addition: 201 tracked paths, 33 evidence records, 9 PASS, 3 N/A, 0 FAIL, 2 PARTIAL; scan 1, report/source 0/0; manifest digest `2ae85f3154d4daeaa6134e28e93196ace628a02d2eb170ce22d78985c18404aa`. Rules 005/006 corrected by actual repository/workflow changes, 008/009 remain conservatively partial. No relaxation of verifier.
- Official Actionlint 1.7.12 archive checksum verified; candidate workflow and inert example accepted. Git whitespace and exact patch-replay checks required before handoff. New hosted candidate CI is NOT RUN until maintainer DCO/push.

## Manual hosted positive live observation (pending)

After reviewed patch merge on the trusted public repository, the CI workflow adds an opt-in manual dispatch (not an automatic publication or deployment). Choose the trusted default branch; enter the **previously completed** reviewed public CI values:

| Input | Value for historical positive probe |
|---|---|
| observed_sha | `7327608117ac023a7703db48813a16a45a20d285` |
| observed_run_id | `53308761756` |
| observed_attempt | `1` |

The run performs the ordinary locked tests/build and a separate positive observation in the already built CLI, with fixed repository ID 1519774536 and CI workflow ID 475935315, exact SHA/run/attempt, three required jobs and the two named action-candidate steps. The CLI reads official HTTPS GitHub API, no private scope, token, output upload, or supplied arbitrary endpoint. Only verify and print a fixed success message after live observed-pass and artifact integrity checks; it cannot certify the workflow currently running. Choose a later confirmed completed run if the historical one is unavailable or superseded. A real failure remains a blocker and must be investigated, not skipped. Hosted dispatch **NOT RUN**; enable/execute only after owner reviews, DCO and merges the candidate, and request the manual observation explicitly.

## Disposition

Do not tag or publish yet. Require reviewed exact final source/tree, exact main CI, positive hosted or other direct public API observation, independent review/known-limitation disposition, exact source/build/install usage, distribution method (source-only alpha or reviewed checksummed binaries) and maintainer approval under [release policy](../release-policy.md). First alpha is a bounded preview, not certification or a PASS claim for all projects. SDK/MCP and commercial platform remain separate P4/later scope.
