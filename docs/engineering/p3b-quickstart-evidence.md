# P3-B developer onboarding candidate evidence (issue #7)

Base: main at `1a9056c142fabf2dedc7095a2557b2ee7cdf5973`; exact Core/CLI source unchanged. Scope: README, roadmap, quickstart, release stages, inert manual workflow reference and local smoke harness. No new crate/dependency, rule/schema change, provider, target app dependency, network service or release. The sample pins the accepted base, not this docs-only working tree.

## Actual verification — 2027-01-02 WIB

Environment: Linux x86_64; Git 2.56.1; rustc 1.101.0 (4fe83d837 2026-12-22); pinned locked dependency fetch. Debug CLI local SHA-256 `07e93e45e5fc901653a7bcf540f2dc46446e09c06e8d6130cc4fa225967265fa` (not a release artifact).

| Command | Actual result |
|---|---|
| cargo fetch --locked | PASS |
| cargo build --workspace --locked --offline | PASS |
| cargo fmt --all -- --check | PASS |
| cargo test --workspace --locked --offline | 195 passed, 0 failed, 0 ignored; 21 test executables |
| cargo clippy --workspace --locked --offline --all-targets -- -D warnings | PASS |
| cargo deny --locked check advisories licenses sources (0.22.3, release asset SHA checked) | PASS |
| python3 examples/ci/smoke-test.py | 7/7 synthetic local scenarios PASS |
| parse inert workflow YAML and validate read-only permissions/manual trigger | PASS (local PyYAML 6.0.3 inspection only; not a project dependency) |
| git diff --check | PASS |

Synthetic test evidence:

- Clean: scan 0; report 0; source 0; Markdown 0; actual reference gate 0.
- Adverse: scan 1; report 0; source 0; actual gate 1 (valid adverse report never becomes PASS).
- Stale: old report source 0; expected SHA mismatch 1; checkout-gate mismatch 1.
- Tampered manifest: verify-report 4; verify-source 4.
- Missing commit: scan 3; verify-report 0; verify-source 3; incomplete never counted as PASS.
- Dirty repair: committed adverse report source 0; gate 1, uncommitted repair ignored.

- Quickstart: injected clone failure 64 terminates before any later command; all documented Bash blocks syntax PASS. Corrected after independent review identified stale-binary/failed-preparation hazard.

Actual shell from the inert YAML final gate step was run on temporary normal Git fixtures. The sample checkout/build steps were exercised as equivalent local clone, pin and build; hosted GitHub workflow execution NOT RUN. Synthetic static PASS is not proof of operational security. Real adopter dogfood, independently authenticated CI execution evidence, independent reviewer, additional platforms, published SDK/Action, package distribution and tag remain OPEN. No target code executed; no private consumer/project data or credentials in fixtures. Maintainer controls merge/release and actual contributor DCO.
