# VORHEM Assurance Core

**AI builds. Evidence verifies.**

VORHEM Assurance Core is an early-stage open-source project exploring deterministic, developer-friendly software outcome assurance. The goal is to help humans and AI-assisted development teams verify an exact immutable software revision against declared requirements and traceable evidence, with clear coverage and limitations.

## Project status

This repository is a documentation and governance bootstrap. The verifier, CLI, public schemas, SDKs and benchmark harness are not yet released. No production readiness, correctness, independent certification or ISO conformity is claimed. Do not use unreleased interfaces as a security boundary.

## Design principles

- **Evidence before assertion.** A producer's completion claims are not test evidence. Bind claims to exact source revision, artifacts, approved criteria and provenance.
- **Deterministic authority.** AI can propose findings, never silently approve verification or waive mandatory requirements.
- **Read-only by default.** Assessment does not execute arbitrary target repository content or mutate the assessed subject.
- **Truthful coverage.** Missing, stale, contradictory or synthetic evidence must be labeled; do not infer actual runtime behavior or universal correctness.
- **Independent challenge.** The verifier itself must be tested against a reviewed, pinned reference corpus outside the candidate implementation.
- **Portability.** Prefer documented contracts, offline verification, reproducible outputs and open integrations over provider lock-in.

## Roadmap

Read [the roadmap](ROADMAP.md), [governance](GOVERNANCE.md), [contributing](CONTRIBUTING.md), and [security policy](SECURITY.md). Start with an issue before substantive changes. The initial public core will be separately reviewed for source rights, dependencies and secrets before import. No private product source or customer data belongs here.

## License

Apache License 2.0; see [LICENSE](LICENSE). This license does not grant rights to project trademarks or to third-party material outside its applicable license. External standards and proprietary publications are not redistributed by this project.
