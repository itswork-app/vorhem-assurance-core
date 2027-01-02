# AivoGT Assurance Core

**AI builds. Evidence verifies.**

AivoGT Assurance Core is an early-stage open-source project exploring deterministic, developer-friendly software outcome assurance. The goal is to help humans and AI-assisted development teams verify an exact immutable software revision against declared requirements and traceable evidence, with clear coverage and limitations.

The public repository was renamed from `itswork-app/vorhem-assurance-core` to `itswork-app/aivogt-assurance-core`. AivoGT is the project brand; VORHEM is an independent consumer. Current serialized report, evidence, rule and profile identifiers use AIVOGT; historical reports require a rescan rather than relabeling.

## Project status

This repository contains an unreleased Rust core, offline CLI and report schema candidate (0.1.0-alpha.30). SDKs and a benchmark harness are not included. The verifier, CLI and schema are not yet released. No production readiness, correctness, independent certification or ISO conformity is claimed. Do not use unreleased interfaces as a security boundary.

## Design principles

- **Evidence before assertion.** A producer's completion claims are not test evidence. Bind claims to exact source revision, artifacts, approved criteria and provenance.
- **Deterministic authority.** AI can propose findings, never silently approve verification or waive mandatory requirements.
- **Read-only by default.** Assessment does not execute arbitrary target repository content or mutate the assessed subject.
- **Truthful coverage.** Missing, stale, contradictory or synthetic evidence must be labeled; do not infer actual runtime behavior or universal correctness.
- **Independent challenge.** The verifier itself must be tested against a reviewed, pinned reference corpus outside the candidate implementation.
- **Portability.** Prefer documented contracts, offline verification, reproducible outputs and open integrations over provider lock-in.

## Roadmap

Read [the roadmap](ROADMAP.md), [governance](GOVERNANCE.md), [contributing](CONTRIBUTING.md), and [security policy](SECURITY.md). Start with an issue before substantive changes. The initial core is reviewed separately for source rights, dependencies and secrets before distribution. No private product source or customer data belongs here.

## Local candidate verification

The candidate CLI is `aivogt-assurance`. Start with the [developer quickstart](docs/developer-quickstart.md), including an inert CI integration reference, [source-pinned GitHub Action preview](docs/github-action-preview.md) and explicit [release policy](docs/release-policy.md). See [CLI contract](docs/cli-contract.md) for command and exit-code semantics. It works on supported Unix systems with a local Git repository and no hosted account.

Use pinned Rust 1.101.0 and the committed lockfile (run cargo fetch --locked before offline checks):

```
cargo fmt --all -- --check
cargo test --workspace --locked --offline
cargo clippy --workspace --locked --offline --all-targets -- -D warnings
cargo deny --locked check advisories licenses sources
```

Collection subprocess, same-group cleanup on normal/nonzero exit, and child Git environment isolation boundaries are verified on Linux fixtures; the caller's installed Git/PATH and repository-local configuration remain trusted inputs. Stored alternate declarations and redirected Git metadata layouts are rejected before child Git invocation, assuming stable local metadata; this is not general filesystem containment. Direct/conditional Git configuration includes and symlinked or nonregular config files are rejected with a bounded no-includes parser preflight, including config.worktree; other config values remain trusted. Unimplemented non-Unix bounded invocation fails closed. The YAML parser has a 100,000-event per-parse ceiling and bounded direct input; no partial root is returned on exhaustion. Retained workflow trees share a 500,000-event ceiling and are discarded on exhaustion, producing an incomplete assessment. Strict JSON direct input is capped at 16 MiB and 1,000,000 structural items per parse. Whole-process RSS limits, hard parser preemption, macOS/Windows runtime and independent outcome verification remain open.

## License

Apache License 2.0; see [LICENSE](LICENSE). This license does not grant rights to project trademarks or to third-party material outside its applicable license. External standards and proprietary publications are not redistributed by this project.

See [NOTICE](NOTICE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for attribution.
