# Offline CLI contract

Status: unreleased candidate 0.1.0-alpha.29. The executable is `aivogt-assurance`. The CLI depends on the version-matched core and its embedded report schema, not any hosted API.

## Build and use

Fetch approved dependencies first, then build from the pinned workspace:

```sh
cargo build --workspace --locked --offline
target/debug/aivogt-assurance version
target/debug/aivogt-assurance scan --repo /path/to/local/repo --commit FULL_LOWERCASE_COMMIT_SHA --repository owner/repo > report.json
target/debug/aivogt-assurance verify-report --report report.json
target/debug/aivogt-assurance verify-source --repo /path/to/local/repo --report report.json
```

The repository path must be an explicit local Git root (ordinary worktree with its own .git directory or bare repository); parent discovery is rejected. Supply a complete lowercase SHA-1 or SHA-256, not a branch, tag or abbreviation. The caller-supplied owner/repo is a label, not proof of repository ownership, origin authenticity or provenance. Git resolves and reads the immutable commit; the CLI does not execute repository workflows, open a hosted account, upload reports, or write into the repository. The application writes reports only to stdout; shell redirects are explicitly caller-controlled, and can overwrite a file if the caller chooses an existing output path. Do not write reports inside an untrusted checkout or share them without reviewing potentially sensitive repository path names.

Default output is JSON; `--format markdown` renders the same validated report as human-readable text. Terminal control characters other than newline are escaped in Markdown, but report text can still contain untrusted repository-controlled Markdown and should be rendered in an appropriately sanitized viewer. Verify uses JSON only. It never silently accepts invalid or non-UTF-8 input or an unsupported namespace. The Unix verifier refuses final-path symlinks, nonregular files and reports above 16 MiB, including files growing during reading. JSON and Markdown outputs are bounded at 16 MiB after serialization/rendering. The strict JSON parser additionally limits direct input to 16 MiB and counts at most 1,000,000 structural items (every JSON value/container and object key) before deserializing them; exhaustion is InputLimitExceeded and CLI invalid-report exit 4. These admission ceilings are not hard caps on memory allocated by the parser, schema validator or report builder.

## Exit codes

| Code | Scan | Verify-report |
|---|---|---|
| 0 | COMPLETED; no FAIL, PARTIAL or UNVERIFIED rule verdict | Valid report structure, semantic consistency and integrity digest; regardless of its recorded verdicts |
| 1 | COMPLETED with adverse rule result | Not used |
| 2 | Bad arguments, unsupported platform, local path or I/O failure | Bad arguments, file/input or I/O failure |
| 3 | Incomplete, failed, cancelled, or completed with limitations; read the report | Not used |
| 4 | Generated report invalid or beyond output budget | Invalid JSON/schema/semantic/digest report (including previous candidate schemas 0.1.0 through 0.16.0) |

Exit 0 in scan does not certify the repository or establish operational security. NOT_APPLICABLE static rules do not count as adverse. A valid incomplete report can be verified successfully; it remains incomplete. A missing syntactically valid commit returns a validated incomplete report (3) if the report can be generated. No silent provider fallback is implemented.

## Source verification

verify-source additionally checks the declared full inventory count, the profile's inclusion/exclusion and format scope, each referenced file's tracked path, Git object ID and declared size, and claimed raw content SHA-256 (unique path read, bounded budgets). Parsed success/partial evidence must retain its content hash. Inventory evidence facts must agree with actual inventory. It resolves the report's exact commit, not the dirty worktree. Source match exits 0 with explicit statement that rule truth is not verified. Report invalidity or source mismatch exits 4; incomplete assessment, unavailable commit, incomplete inventory or resource exhaustion exits 3. Usage/I/O errors exit 2. It validates committed evidence fields, not every parser fact, actual provenance of authorship, numeric parser coverage or the correctness of the rule verdict. It relies on the trusted local Git implementation and is not an independent implementation of Git. No source data is uploaded.

## Platform and security boundaries

Scan and verify-source share the core collector's child-only environment allowlist: no inherited Git selectors, config injection, environment object alternates or global/system config; only the trusted caller PATH, fixed locale and explicit read-only Git controls. The library does not mutate the embedding process environment; prompts, transports, replace refs, optional locks and lazy fetching are disabled. This is not an OS sandbox; use a trusted installed Git executable, explicit local repository and trusted runtime. Before every Git invocation, the collector rejects stored object alternate declarations (including dangling symlinks), gitfiles/linked worktrees, commondir and symlinked object-layout directories; an unsupported layout produces incomplete evidence. See [Git repository layout](https://git-scm.com/docs/gitrepository-layout). A regular independent clone is supported. Each present config/config.worktree must be a regular file at most 256 KiB. Before repository-aware Git invocation, bounded Git config --file --no-includes --null --name-only --list runs outside repository discovery; direct and conditional include path keys (including inactive conditions), unreadable/malformed configs, symlinked configs and output-budget failures make collection incomplete. See [Git config](https://git-scm.com/docs/git-config). Other local configuration settings, filesystem redirections and concurrent repository metadata changes remain trusted; full adversarial repository/environment containment is not yet proven. Non-Unix scan and file verification fail closed rather than admitting an unbounded platform adapter. Linux is the tested platform. The streaming YAML profile admits at most 100,000 events per parse and withholds partial root on exhaustion. The workflow loader also has a cumulative 500,000-event budget across retained files; it discards successful prefixes and exits with incomplete evidence when exhausted. This is a structural per-parse ceiling, not a hard wall-clock/whole-process RSS bound or interruption of an upstream parser call. Whole-process RSS, parser interruption, Windows/macOS runtime evidence, comprehensive independent rule truth verification and public release remain open. This tool is not a certification authority.

Linux bounded Git process cleanup also covers normal and nonzero exit after EOF: observe exit without reaping, signal the original same-process-group descendants, then reap the leader and retain its true status. The embedding process must exclusively own these children (no independent child reaper); no claim for descendants changing process groups/sessions or uninterruptible kernel work. This behavior was proven with synthetic same-group delayed-write fixtures, not arbitrary executable content. Non-Linux Unix retains prior behavior and is NOT RUN for this added guarantee. See [Linux waitid](https://man7.org/linux/man-pages/man2/waitid.2.html) and [kill](https://man7.org/linux/man-pages/man2/kill.2.html).

## External advisory evidence (candidate)

The separate [zizmor P3-A import contract](external-zizmor-advisory.md) adds a bounded offline sidecar command (`import-zizmor`). No scanner execution, no changes to deterministic rule reports. All admitted external evidence remains UNVERIFIED (exit 3), even when declared source hashes match.

The separate [GitHub Actions CI evidence boundary](external-github-ci-evidence.md) (P3-C.2, crate `aivogt-ci-github`) adds read-only sidecar commands `observe-github-ci`, `import-github-ci`, and `verify-ci-evidence`. Live official GitHub REST API observation (`GITHUB_API_LIVE_OBSERVATION`, exit 0 when all checks pass) is strictly separated from unauthenticated local JSON import (`IMPORTED_UNAUTHENTICATED_JSON`, always UNVERIFIED / exit 3 at best). Green CI evidence never alters deterministic Core rule verdicts or schema and is never a proof of whole-software correctness.
