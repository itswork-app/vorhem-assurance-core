# Roadmap (proposed)

This is a planning document, not a delivery promise or release authorization. All dates and expansion are conditional on maintainer review and evidence.

| Milestone | Proposed scope | Acceptance |
|---|---|---|
| P0 Foundation | Public governance, license, contributor guide, security policy, CI and release/PR workflow | reviewed repository, verified checks, main protection, explicit source import plan |
| P1 Deterministic verifier | Read-only Rust local core/CLI and portable versioned reports | authorized source extraction, license/secret audit, reviewed rule and negative fixtures, reproducible output |
| P2 Independent bootstrap | Reference fixtures and a separate reviewed verification harness for the verifier itself | detect stale/tampered/incomplete evidence; no circular PASS; exact source/artifact binding |
| P3 Developer integration | Narrow GitHub/CI evidence adapters and documented API, local safe defaults | permission boundary, real sample journeys, recoverable failures, interoperable report validation |
| P4 Extensibility | SDK and optional cross-provider task evidence imports | conformance tests, actual developer demand, versioning and isolated contracts |

A future agent trust network is research only. This project does not authorize agents to execute tools, payments, deployments or modify targets. Implementation must not be started from a roadmap promise alone.

## Developer adoption sequence (P3)

P3-A bounded external advisory input precedes P3-B developer quickstart/portable CI reference (issue #7). Next scoped candidates: P3-C independent read-only dogfood and CI evidence boundary, P3-D reusable integration and first public CLI alpha after [release gate review](docs/release-policy.md), P4 versioned SDK/API and optional MCP only after reviewed contracts and demand. Keep consuming repositories independent; no runtime dependency or mandatory hosted account. Each next slice requires explicit reviewed scope; this roadmap is not release authorization.
