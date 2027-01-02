# Changelog

This project follows Semantic Versioning for the package, with profile, rule pack and report schema versions tracked separately. Public release requires rights, compatibility and independent evidence review.

## Unreleased — 0.1.0-alpha.30 AIVOGT namespace and Bun declarations

- Break report compatibility explicitly: schema 0.19.0, profile 0.2.0, rule pack 0.1.17; migrate current emitted AIVOGT identifiers and require a new scan for legacy reports.
- Rule 004 v0.1.7 admits canonical Bun text/legacy binary lockfile presence and bounded explicit root membership; Rule 006 v0.1.6 admits direct literal Bun test declarations only. Dart lockless purpose remains unverified. CI evidence sidecar contract 0.2.0 rejects 0.1.0 inputs. Historical pins, artifacts and third-party identifiers are unchanged. No dependency or release change.

## Unreleased — 0.1.0-alpha.29 AivoGT brand reconciliation

- Rename current Rust workspace packages and CLI to AivoGT; update canonical repository links and active CI commands. Preserve serialized schema, evidence and rule identifiers, historical evidence, pinned verifier commits and their legacy binaries. No new dependencies, rule behavior or release authorization.

## Unreleased — P3-E first alpha readiness candidate

- Add bounded dependency-update configuration and separate existing test declaration; retain conservative PARTIAL results for local composite action coverage. Add opt-in manual official API observation of a previously completed public CI run; hosted positive observation and release approval remain pending. No Core, schema, rule, dependency or release change.

## Unreleased — P3-D reusable Action preview

- Add opt-in Linux source-pinned composite static gate, exact detached checkout/subject binding, private scratch cleanup, fail-closed outcome handling, inert consumer workflow and synthetic Action CI fixture. No Core or report schema change; release authorization separate.

## Unreleased — P3-C.2 GitHub Actions CI evidence boundary (separate sidecar)

- Added separate `vorhem-ci-github` crate and CLI sidecar commands (`observe-github-ci`, `import-github-ci`, `verify-ci-evidence`) implementing contract `urn:vorhem:assurance:ci-evidence:github-actions:0.1` (`0.1.0`).
- Verifies repository ID, exact 40-char lowercase head SHA, workflow path/ID, unique run ID, latest rerun attempt, required jobs/steps, status/conclusion, and strict RFC 8288 pagination against `https://api.github.com` read-only with fail-closed behavior and zero new third-party dependencies.
- Enforces an explicit provenance boundary between live official API observation (`GITHUB_API_LIVE_OBSERVATION`) and unauthenticated local JSON import (`IMPORTED_UNAUTHENTICATED_JSON`, always `UNVERIFIED` / exit 3), with explicit non-claims that green CI does not prove whole-software correctness.
- P3-C.2A remediation: rejects contradictory run/attempt/listing status or conclusion before admitting evidence, safely normalizes GitHub ref-qualified workflow paths (`@ref`) with strict ref and SHA/ID validation, and re-fetches latest run detail after reading all jobs to reject race reruns/superseded attempts within the documented post-jobs snapshot boundary.
- P3-C.2B: preserve every asserted workflow ref, accept valid bounded Git ref characters, prioritize pinned stale attempts, validate selected run identity and event, bind pagination continuations and harden report structural integrity and JSON media-type checks.
- P3-C.2C: validate workflow qualifiers only for the explicitly pinned run while preserving matching sibling counts, full collection validation and fail-closed unpinned discovery.
- Zero changes to `vorhem-assurance-core` (`0.1.0-alpha.28`), rule pack (`0.1.16`), or report schema (`0.18.0`).

## 0.1.0-alpha.28 — 2027-01-02 (unreleased candidate)

- P3-C.1: bounded Dart/Pub same-directory manifest and lockfile evidence, without guessing application/library policy or workspace attribution; excluded, ambiguous or malformed candidates remain UNVERIFIED.
- Recognize narrow direct Flutter/Dart test declarations and literal options; accept one trailing directory slash and reject mixed Flutter unit/integration roots in one invocation. No execution evidence or language compiler integration.
- Rule 004 v0.1.6 and 006 v0.1.5, rule pack 0.1.16, report schema 0.18.0: rescan older reports. No dependencies or profile change.

## 0.1.0-alpha.27 — 2027-01-01 (unreleased candidate)

- Match verified CTest 3.29.0 separate and compact parallel counts with one optional leading plus, including zero and leading zeros. Reject unsupported equals forms (short form fails, long form may be ignored) and retain conservative unknown/nonexecution rejection. No runtime execution or platform-specific range claim.
- Rule 006 v0.1.4, rule pack 0.1.15, exact report schema 0.17.0; rescan older reports. No dependency or profile change.

## 0.1.0-alpha.26 — 2027-01-01 (unreleased candidate)

- Accept the optional CTest >= 3.29 parallel level in bounded rule 006 declarations, preserve separate following switches, and reject invalid explicit counts. Zero and omitted levels are not execution evidence.
- Rule 006 v0.1.3, rule pack 0.1.14, exact report schema 0.16.0 (rescan older reports). No dependency or profile change.

## 0.1.0-alpha.25 — 2027-01-01 (unreleased candidate)

- Fix shared Dockerfile candidate selection for ordinary source names, preserving explicit candidates and excluded/case collisions (rules 011/015).
- Bound affirmative Go test, CTest and pytest option profiles; compile/list/collection-only and unresolved options no longer establish test declaration (006).
- Preserve unquoted shell newline boundaries, comments and escaped newline continuation in direct JSON RUN shell scripts; unsupported forms remain unresolved (015).
- Rule pack 0.1.13 and report schema 0.15.0 require rescanning earlier candidate reports. No dependency or profile change. Align DCO documentation with required contributor sign-off.

## 0.1.0-alpha.24 — 2027-01-01 (unreleased candidate)

- Bound strict JSON input bytes and count structural items before each value/key deserialization, rejecting dense invalid report input before a full value tree is constructed. No schema/rule-pack change; this is the final P0.3 resource admission slice, not hard process RSS or preemption.

## 0.1.0-alpha.23 — 2027-01-01 (unreleased candidate)

- Share a 500,000-event budget across retained workflow YAML parse trees. Stop collecting at exhaustion, discard successful prefixes, and withhold dependent claims as incomplete. Release workflow trees after rule evaluation. No rule/schema version changes; no hard process RSS or parser preemption guarantee.

## 0.1.0-alpha.22 — 2027-01-01 (unreleased candidate)

- Bound streaming YAML event consumption to 100,000 events per parse, fail closed without partial root, and enforce direct byte/line/depth/alias ceilings. No rule or schema version changes: parser resource admission only. Whole-process RSS, aggregate AST memory and hard parser preemption remain open.

## 0.1.0-alpha.21 — 2027-01-01 (unreleased candidate)

- Reject direct and conditional repository Git configuration includes using bounded trusted Git key enumeration without recursive includes or repository discovery. Reject symlinked, nonregular and oversized config/config.worktree files; preserve ordinary independent worktree and bare collection. No schema/rule-pack change; other config settings and metadata races remain outside the verified boundary.

## 0.1.0-alpha.20 — 2027-01-01 (unreleased candidate)

- Reject repository-stored object alternates and redirected Git metadata layouts before every collector invocation. Ordinary independent worktrees and bare roots remain supported. No schema or rule-pack change; local configuration and concurrent metadata mutation remain outside the proven boundary.

## 0.1.0-alpha.19 — 2027-01-01 (unreleased candidate)

- On Linux, preserve ownership of the waitable Git process-group leader through same-group cleanup after success and nonzero exit; do not reap before signalling the original group. Preserve existing timeout/output-limit paths and actual child status.
- Actual synthetic subprocess and independent CLI launcher fixtures cover success, nonzero, timeout and output overflow. This is not an OS sandbox, escaped-session containment, child-reaper coordination, hard parser preemption or whole-process memory bound. No schema/rule policy or dependency change.

## 0.1.0-alpha.18 — 2027-01-01 (unreleased candidate)

- Apply Git child environment isolation to all core library entry points, removing CLI process-global environment mutations. Preserve trusted caller PATH; suppress inherited selectors, config injection and global/system Git config. Deny ambient alternate object stores.
- Actual isolated Git fixture proves foreign commit denial, source verification and unchanged embedding environment. Repository-local configuration, stored alternates, trusted Git/PATH, hard parser interruption and whole-process memory bounds remain outside this proof. No schema or rule policy change.

## 0.1.0-alpha.17 — 2027-01-01 (unreleased candidate)

- Harden rule 015 with bounded FROM tag/digest and inherited final-stage USER classification; detect direct literal shell pipelines rather than line substrings and preserve incomplete evidence.
- Harden rule 016 with scoped typed Compose/Kubernetes and literal Terraform AWS ingress declarations, with unknown syntax and excluded candidates failing closed; retain accepted-only mixed failure evidence.
- Report schema 0.14.0, rule pack 0.1.12, rule 015 0.1.2 and rule 016 0.1.1. No public release, registry trust, provider, cloud or runtime claim.

## 0.1.0-alpha.16 — 2027-01-01 (unreleased candidate)

- Rule 011 rejects unsupported or malformed Dockerfile USER/stage semantics and incomplete/case-ambiguous Dockerfile selection; rule 012 recognizes conventional direct guidance candidate locations and folded names while rejecting excluded/colliding or unreadable candidates. Presence only, no content or runtime assurance.
- Rule 015 retains insufficient evidence but cites accepted-only for mixed FAIL (policy unchanged). Rules 011/012/015 definitions 0.1.1, rulepack 0.1.11, schema 0.13.0. Rescan older reports.

## 0.1.0-alpha.15 — 2027-01-01 (unreleased candidate)

- Rules 009/010: distinguish literal checkout refs/boolean inputs from malformed and ambiguous declarations, validate typed trigger forms, restrict head-checkout signals to exact expressions, and reject ambiguous workflow selection/tags.
- Rules 007–010: retain incomplete evidence but only cite accepted evidence for FAIL claims; fixes mixed-evidence report invalidation. Changes to 007/008 are claim evidence only, rule versions 0.1.2; 009/010 0.1.1; rule pack 0.1.10, schema 0.12.0. Rescan older reports.

## 0.1.0-alpha.14 — 2027-01-01 (unreleased candidate)

- Rules 007/008: validate permission scope/value pairs, distinguish invalid and missing declarations from known writes, reject ambiguous workflow selection and tags, and validate direct literal action/reusable workflow references and Docker digests. Malformed uses retains insufficient evidence rather than emitting an invalid report.
- Rules 007/008 definitions 0.1.1; rule pack 0.1.9; schema 0.11.0. Rescan earlier reports.

## 0.1.0-alpha.13 — 2027-01-01 (unreleased candidate)

- Rules 005/006: reject ambiguous excluded candidates, unsupported explicit tags, unsupported Dependabot version or interval, and CI substring/reporter false positives; recognize only simple exact literal test declarations. Other workflow verdicts unchanged.
- Rules 005/006 definitions 0.1.1, rule pack 0.1.8, report schema 0.10.0. Rescan earlier candidate reports.

## 0.1.0-alpha.12 — 2027-01-01 (unreleased candidate)

- Rules 002/003: excluded canonical and case-alias tracked candidates prevent complete selection; CODEOWNERS unsupported negation, bracket range forms and escaped-leading-hash patterns cannot establish valid entries.
- Rule 002/003 definitions 0.1.1; Rule 004 remains 0.1.5; rule pack 0.1.7, schema 0.9.0. Rescan earlier candidate reports.

## 0.1.0-alpha.11 — 2027-01-01 (unreleased candidate)

- Rule 004: deny root Cargo lock attribution when excluded case-alias objects conflict with root manifest, root lock or member manifest. Use a shared inventory index for ancestor checks. No change to same-directory lock presence.
- Rule 004 definition 0.1.5, rule pack 0.1.6, report schema 0.8.0. Rescan earlier candidate reports.

## 0.1.0-alpha.10 — 2027-01-01 (unreleased candidate)

- Rule 004: bounded literal pnpm workspace membership and shared-lock proof using root/member strict JSON and a separately hashed YAML declaration. Unsupported config, tags, overrides, and ambiguous membership remain UNVERIFIED. Presence only, not resolution.
- Rule 004 definition 0.1.4, rule pack 0.1.5, report schema 0.7.0. Rescan earlier candidate reports.

## 0.1.0-alpha.9 — 2027-01-01 (unreleased candidate)

- Fix false root lock coverage for npm/Yarn with strict bounded JSON literal workspace proof; ambiguous roots and pnpm root fallback are UNVERIFIED.
- Rule 004 definition 0.1.3, rule pack 0.1.4, report schema 0.6.0. Rescan earlier candidate reports.

## 0.1.0-alpha.8 — 2027-01-01 (unreleased candidate)

- Fix false Cargo root-lock coverage: bounded explicit literal membership proof; ambiguous workspace attribution is UNVERIFIED. Both manifests have raw hash evidence.
- Rule 004 definition 0.1.2, rule pack 0.1.3, report schema 0.5.0 (rescan prior candidates). npm-family workspace attribution remains open.

## 0.1.0-alpha.7 — 2027-01-01 (unreleased candidate)

### Fixed
- Rule 004 now classifies Poetry using typed TOML tables/dotted/quoted keys and the official Poetry backend string, not substring matching comments and strings. Unreadable, malformed, unsupported shape or out-of-budget classification withholds the lockfile coverage verdict.
- Preserve raw manifest SHA-256, path, byte length and classifier status in evidence, including non-Poetry and unresolved classifications. Rule 004 definition 0.1.1, rule pack 0.1.2, report schema 0.4.0 incompatible (rescan previous candidates).

### Added
- Pinned TOML parser, bounded candidate input and depth checks without unbounded feature; independent fixture outcome and source-evidence checks. Whole-process resource enforcement remains open.

## 0.1.0-alpha.6 — 2027-01-01 (unreleased candidate)

### Fixed
- Count distinct tracked paths for retrieval, parser attempts and skips, even when multiple rules read the same blob; two different paths with identical bytes still count independently. Repeated reads still consume byte budget.
- Reject impossible coverage counts, and refuse complete discovery for malformed duplicate tracked paths. Schema 0.3.0 changes coverage semantics incompatibly; rescan prior candidate reports.

### Added
- Bounded offline verify-source checks declared tree inventory, exclusions, evidence path/ Git object ID/size and content SHA-256 against the immutable local commit, with no worktree dependence. Incomplete or unavailable source is not a verified result.
- Actual executable and independent Git fixture tests distinguish consistent but forged source claims from raw source evidence; this does not yet re-evaluate every rule's truth.

## 0.1.0-alpha.5 — 2027-01-01 (unreleased candidate)

### Fixed
- Require complete registered rule set and evidence references for every result; each adverse rule must retain a corresponding finding with matching severity and evidence links.
- Reject falsely completed assessments with unverified rules, collection errors or extra exclusions; failed/cancelled/incomplete assessments cannot authorize dependent verdicts.
- Reject contradictory subject-binding facts or a PASS supported by failed/partial/unsupported/limited parser evidence.
- Report wire contract advances incompatibly to schema URI version 0.2 (schema 0.2.0); repository profile and rule pack semantics unchanged. Older candidate reports require rescan, not relabeling.

### Tested
- Independent synthetic minimal-repo expectations for all 14 rules, rehashed report mutation probes and actual CLI negative verification.

### Open
- Independent truth of all possible verdicts/evidence provenance, unique coverage counters and resource/OS containment, source rights and public release.

## 0.1.0-alpha.4 — 2027-01-01 (unreleased candidate)

### Added
- Offline `vorhem-assurance` executable: version/help, scan explicit local Git root and immutable SHA, JSON/Markdown output, bounded verify-report.
- Stable exit code contract distinguishing completed clean/adverse results, incomplete or limited assessments, I/O errors and invalid reports. Successful verification means integrity/structure, not independent truth.
- CLI integration tests exercise real synthetic Git commits, missing SHA, environment redirection, read-only behavior, report tampering and bounded file input.

### Open
- Whole-process limits, hard parser preemption, full untrusted Git-config/environment containment, independent outcome oracle, platform/runtime acceptance and release rights.

## 0.1.0-alpha.3 — 2027-01-01 (unreleased candidate)

### Changed
- Established the Vorhem package, report schema, repository profile, registered rule IDs and evidence-tool identities as the distinct public candidate namespace.
- Constrained schema validation to the registered identifiers and versioned profile/rule-pack contract. Legacy reports must be rescanned, not relabelled.
- Removed private document references and assessment-mark claims; added a self-contained report contract. Rule evaluation semantics and resource ceilings are unchanged.

### Open
- Offline CLI, source rights and notices, cross-platform resource acceptance, independent outcome oracle and public release acceptance.

## 0.1.0-alpha.2 — 2027-01-01 (unreleased candidate)

### Fixed
- Bound direct Git subprocess output and command deadlines on Unix; terminate owned process groups on overflow/timeout, discard stderr and deny unimplemented non-Unix fallback.
- Count all tracked tree entries including skipped symlinks/submodules; cap candidate reads, aggregate retrieval, per-file and assessment collection time; withhold dependent rule verdicts if evidence collection is incomplete.
- Reject rehashed reports that claim dependent verdicts despite incomplete coverage; rule pack version 0.1.1 reflects changed gating semantics; report schema version remains 0.1.0.

### Open
- OS-level RSS bounds for the entire scanner, hard parser preemption, Windows implementation and macOS validation, public namespace/CLI, rights and external oracle remain unverified.

## 0.1.0-alpha.1 — 2027-01-01 (unreleased candidate)

### Added
- Isolated offline-only Rust core workspace, pinned lockfile and dependency policy.
- Independent synthetic commit and blob replacement-reference regression probes.

### Fixed
- Git reads ignore mutable replacement refs so an immutable commit or blob identifier cannot silently select another object through that mechanism.
- Replaced unmaintained chrono dependency with time, preserving UTC second-resolution RFC3339 output. Scanner version derives from package metadata.

### Changed
- Formatted Rust sources and normalized synthetic fixture repository/contact identifiers. Disabled crate publication in quarantine.

### Unreleased / open
- Source rights and notices, public namespace/schema compatibility, offline CLI, comprehensive independent oracle, resource budget enforcement, full assessment completeness, and public release acceptance remain open. No hosted functionality was ported.
