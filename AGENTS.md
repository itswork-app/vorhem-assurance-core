# Repository engineering instructions

This repository is an early OSS foundation. Read README, ROADMAP, GOVERNANCE, CONTRIBUTING and relevant accepted specifications before work. Do not introduce runtime behavior from a draft plan alone. Scope one checkpoint, verify base remote branch and SHA, preserve existing user work, and use a dedicated topic branch; no direct main commits, force push, automatic merge, release or deployment.

- Evidence comes before assertions. Review actual behavior, not only declarations. Bind proof to revision, artifact, tool/environment and acceptance criteria; mark missing, fixture-only or unrun checks explicitly.
- Deterministic rules own authoritative decisions; model output advisory only; no circular self-certification. No inventing absent requirements or ISO clauses.
- No arbitrary target code execution/writes, secret access or private source/customer data transfers. Source imports require maintainer-approved provenance, license and secret/history review. Do not add dependencies, providers or network services without reviewed need.
- Keep changes focused, test and update docs; add negative/adversarial cases when relevant. Run actual local checks, report exact command/result and blockers. Commit/push remote, verify SHA and PR head, provide handoff from [docs/engineering/handoff.md](docs/engineering/handoff.md). Never manufacture approval, authorship, DCO sign-off, or confidence.
- Maintainer controls merge and release. AI review is advisory, not independent human approval.
