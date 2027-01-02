# Release policy — candidate stages (PO decision, 2027-01-02)

Versions apply to the Core/CLI workspace. Report schema, profile, rule pack, and external adapter contract remain independently versioned. Version examples below are illustrative, not existing tags.

| Stage | Acceptance |
|---|---|
| `0.1.0-alpha.N` | Explicit preview. Source/build instructions, reproducible pinned build, actual adopter/dogfood evidence and documented supported environment, limitations, known findings, no unresolved blocking defects. |
| `0.1.0-beta.N` | CLI and report interfaces sufficiently stable for feedback, real integrations tested, compatibility/migration behavior documented, independent review. |
| `0.1.0-rc.N` | Release candidate scope frozen, full applicable regression and security/licence checks, packaging/install verification, exact artifact digests, release rollback/recovery instructions. |
| `0.1.0` | Initial stable release within its explicitly scoped promises and platform support; all mandatory gates and maintainer approval. No implied universal security or certification. |
| `1.0.0` | Public API compatibility commitment, mature documented interface and maintained support policy; separate approval. |

Use SemVer pre-release increments for material changes; independently version breaking schemas and explain rescanning/migration. Never retroactively move published tags. Each release requires exact immutable source/tree, approved scope, changelog, rights/licence and dependency review, actual test outcomes (including NOT RUN and limits), independently reviewed evidence, verified CI for that exact SHA, and maintainer disposition. Pin the actual artifact checksum if distributing binaries. No release or package publication is authorized merely by a successful build, CI check, or roadmap claim. The maintainer separately authorizes tag and publication. No SDK or enterprise expansion is a prerequisite for the first usable public alpha. Current status remains unreleased candidate.
