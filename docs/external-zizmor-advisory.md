# P3-A external zizmor advisory adapter (contract 0.1.0, unreleased candidate)

Issue #5; alpha.27 base 7a454d7cbf9070167011eecf394cc3053686c07e. This is a separate sidecar, not a deterministic rule verdict or independent assurance claim. No change to the existing core report schema, rule pack, or version.

## CLI and admitted format
```sh
aivogt-assurance import-zizmor --repo /local/trusted/git-root --commit FULL_COMMIT_SHA --report /local/raw.sarif [--provenance /local/provenance.json]
```

This importer does not execute zizmor, workflows or target code; it reads explicit regular UTF-8 input files and immutable local Git objects through the existing bounded collector, never fetches remote inputs, never follows SARIF references, never writes target data and produces stdout only. Existing Git trust assumptions apply. File inputs are limited to 16 MiB each; strict duplicate-key, integer-only JSON, depth 32 and structural item admission bounds reused. Repo inventory/file/aggregate/time budgets are unchanged; no whole-process RSS guarantee. Non-Unix unimplemented bounded file input fails closed.

Supported profile is deliberately smaller than generic SARIF: one run, one invocation, raw SARIF 2.1.0 from pinned zizmor 1.34.0, explicit relative top-level workflow paths `.github/workflows/*.yml` or `*.yaml` (ASCII filename only). No alternate tool, versions, remote paths, URI escapes, absolute paths, path traversal, URI bases, external property files, artifact indexes, unsupported properties, unknown structural fields, duplicate declarations or unsupported output shapes. Expected code-flow locations must exactly match unique result locations; declared findings refer to listed rule IDs, carry at least one primary location, and have no repeated (rule ID, primary physical path/start/end line and column) anchor regardless of diagnostic text, snippet, symbolic annotations, severity, or ordering. This conservative profile rejects ambiguous co-located results instead of inflating counts. Findings with explicit non-Regular persona are unsupported and rejected. Only actual observed fixture shape is supported. Other legitimate SARIF shapes may fail closed; support is not claimed for all zizmor audits or generic SARIF. This is a purpose-built strict subset, not a universal SARIF validator.

## Producer declaration
The caller may supply independently stored explicit scope and source-binding claims with the following fields (null or absent fields remain unverified; unknown fields rejected):

```json
{"version":"0.1.0","commit":"FULL_COMMIT_SHA","raw_report_sha256":"LOWERCASE_SHA256","tool":"zizmor","tool_version":"1.34.0","config_sha256":"LOWERCASE_SHA256","exit_code":0,"scope":[{"path":".github/workflows/example.yml","content_sha256":"LOWERCASE_SHA256"}]}
```

Each file must be selected explicitly when generating a report, and its hash must be of the bytes at the declared immutable commit. The only configuration profile admitted is no config, no network, strict collection, SARIF output, default regular persona and no extra arguments except explicit input workflow paths. The configuration digest is SHA256 of the UTF-8 descriptor below, without newline, representing the declared fixed invocation settings; it is **not** independent proof of the actual command or environment:

```text
zizmor 1.34.0 --offline --no-config --strict-collection --format sarif
```

Run the scanner separately in a trusted environment using the settings above. Do not use directory discovery; supply the selected workflow files explicitly. Results must refer to selected tracked files; referenced paths and declared content hashes are compared against committed blobs, ignoring dirty worktree content. This does not establish that the scanner actually read those bytes or covered the declared scope. Raw report hashes compare exact input bytes; a producer who can alter both the report and provenance can fabricate evidence. No signing, attestation, sandboxing, scanner binary authentication, or execution capture occurs in this adapter.

Complete matching declarations plus successful reported execution and declared exit zero produce `source_binding: DECLARED_SOURCE_MATCH`; otherwise `UNVERIFIED`. Missing provenance, missing/empty scope, claimed nonzero, unsuccessful reported execution are not passes. Mismatches explicitly reject. A selected scope need not encompass the full repository; neither a selection nor an empty results list proves coverage. Zizmor SARIF mode can exit zero despite adverse findings. A clean report's SARIF does not establish the scanned sources. The finding persona is not the scanner invocation persona. For example, actual pinned `--persona auditor --min-severity high` output on clean.yml was byte-identical to the default Regular clean SARIF; no raw-report check can distinguish these executions. A visible non-Regular finding is rejected, but a Regular-only or empty report cannot establish the invocation's actual persona, filter flags, configuration or runtime. `DECLARED_SOURCE_MATCH` describes only matching declared source/content digests, not authenticated invocation settings.

Output records raw report and optional provenance digest, commit, pinned tool/version, declared config/exit, scoped matched content hashes and advisory result counts. It excludes raw message/snippet/rule help text. Rule counts help identify advisory findings but are not core verdicts. All admitted records retain `status: UNVERIFIED`, `execution_proof: UNVERIFIED`, `invocation_profile_proof: UNVERIFIED`, `coverage_proof: UNVERIFIED`, and `authority: ADVISORY_ONLY`. Output is deterministic for identical input and immutable source. There is no trusted sidecar signature or independent sidecar-verifier interface in this slice.

## Exit codes
3 = admitted advisory record (always UNVERIFIED), or local source/budget incomplete with no record; read the record or fixed error indicator. 4 = invalid shape or explicit mismatch; no record. 2 = invalid CLI options or input I/O; no record. There is intentionally no 0/PASS or 1/authoritative adverse outcome from this command.

## References
- [zizmor usage](https://docs.zizmor.sh/usage/)
- [zizmor integrations](https://docs.zizmor.sh/integrations/)
- [Pinned zizmor release](https://github.com/zizmorcore/zizmor/releases/tag/v1.34.0)
- [OASIS SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

Fixture provenance is recorded in the CLI test fixtures. No actual private product code, external service token or production inputs were used. Independent review, Windows/macOS runtime evidence, broader output compatibility and authenticated proof of execution remain open.
