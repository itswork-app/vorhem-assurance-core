use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use vorhem_assurance_core::{
    collector::is_valid_commit_sha,
    engine::{scan_repository, ScanOptions},
    external_evidence::{import_zizmor, ImportError},
    model::{
        AssessmentStatus, ResourceLimits, RuleOutcome, PROFILE_ID, REPORT_SCHEMA_ID,
        RULE_PACK_VERSION,
    },
    render::render_markdown,
    source_verify::{verify_source_report, SourceVerificationError},
    validate_report_str,
};
use vorhem_ci_github::{
    import_github_ci_bundle, observe_github_ci, verify_ci_evidence_str, CiEvidenceLimits,
    CiEvidenceRequest, CurlTransport, EvidenceOrigin, RequiredStepSpec,
};

const MAX_REPORT_BYTES: u64 = 16 * 1024 * 1024;
const USAGE: &str = "Vorhem Assurance Core (offline candidate)\n\nUsage:\n  vorhem-assurance version\n  vorhem-assurance scan --repo PATH --commit SHA --repository OWNER/REPO [--format json|markdown]\n  vorhem-assurance verify-report --report FILE\n  vorhem-assurance verify-source --repo PATH --report FILE\n  vorhem-assurance import-zizmor --repo PATH --commit SHA --report FILE [--provenance FILE]\n  vorhem-assurance observe-github-ci --repository OWNER/REPO [--repo-id ID] --commit SHA1 --workflow PATH [--workflow-id ID] [--run-id ID] [--attempt N] --require-job NAME [--require-step JOB::STEP] [--allow-private] [--token-env VAR]\n  vorhem-assurance import-github-ci --bundle FILE --repository OWNER/REPO [--repo-id ID] --commit SHA1 --workflow PATH [--workflow-id ID] [--run-id ID] [--attempt N] --require-job NAME [--require-step JOB::STEP] [--allow-private]\n  vorhem-assurance verify-ci-evidence --evidence FILE\n\nScan reads a local Git repository at a complete immutable SHA and writes a report to stdout.\nVerify-report checks structure and integrity; verify-source also compares evidence to a local commit. Neither proves rule truth.\nImport-zizmor writes separate advisory evidence; admitted records always exit 3 (UNVERIFIED).\nObserve-github-ci reads official GitHub Actions REST API directly (separate from Core verdicts; green CI is not whole-software correctness).\nImport-github-ci validates unauthenticated local JSON bundles and always exits 3 (UNVERIFIED) when matching.\nExit codes: 0 no adverse scan results / valid report / live observed CI pass; 1 adverse completed scan or adverse CI outcome;\n            2 usage or I/O error; 3 incomplete, pending, API error, or unverified import; 4 invalid/tampered/mismatched evidence.\n";

#[derive(Debug, PartialEq, Eq)]
enum Format {
    Json,
    Markdown,
}
#[derive(Debug, PartialEq, Eq)]
enum Invocation {
    Help,
    Version,
    Scan {
        repo: PathBuf,
        commit: String,
        repository: String,
        format: Format,
    },
    Verify {
        report: PathBuf,
    },
    ImportZizmor {
        repo: PathBuf,
        commit: String,
        report: PathBuf,
        provenance: Option<PathBuf>,
    },
    VerifySource {
        repo: PathBuf,
        report: PathBuf,
    },
    ObserveGithubCi {
        request: CiEvidenceRequest,
        token_env: Option<String>,
    },
    ImportGithubCi {
        bundle: PathBuf,
        request: CiEvidenceRequest,
    },
    VerifyCiEvidence {
        evidence: PathBuf,
    },
}

fn parse(args: Vec<OsString>) -> Result<Invocation, &'static str> {
    let mut it = args.into_iter();
    let cmd = it.next().ok_or("command required")?;
    let mut options = it;
    match cmd.to_str() {
        Some("help" | "--help" | "-h") if options.next().is_none() => Ok(Invocation::Help),
        Some("version" | "--version" | "-V") if options.next().is_none() => Ok(Invocation::Version),
        Some("scan") => {
            let mut repo = None;
            let mut commit = None;
            let mut repository = None;
            let mut format = None;
            while let Some(flag) = options.next() {
                let value = options.next().ok_or("missing option value")?;
                if value.is_empty() || value.to_string_lossy().starts_with("--") {
                    return Err("missing or invalid option value");
                }
                match flag.to_str() {
                    Some("--repo") if repo.is_none() => repo = Some(PathBuf::from(value)),
                    Some("--commit") if commit.is_none() => {
                        let sha = value.into_string().map_err(|_| "commit must be UTF-8")?;
                        if !is_valid_commit_sha(&sha) {
                            return Err("commit must be full lowercase SHA-1 or SHA-256");
                        }
                        commit = Some(sha);
                    }
                    Some("--repository") if repository.is_none() => {
                        let name = value
                            .into_string()
                            .map_err(|_| "repository must be UTF-8")?;
                        if !valid_repository(&name) {
                            return Err("repository must be OWNER/REPO");
                        }
                        repository = Some(name);
                    }
                    Some("--format") if format.is_none() => {
                        format = Some(match value.to_str() {
                            Some("json") => Format::Json,
                            Some("markdown") => Format::Markdown,
                            _ => return Err("unsupported output format"),
                        });
                    }
                    _ => return Err("unknown or duplicate scan option"),
                }
            }
            Ok(Invocation::Scan {
                repo: repo.ok_or("--repo required")?,
                commit: commit.ok_or("--commit required")?,
                repository: repository.ok_or("--repository required")?,
                format: format.unwrap_or(Format::Json),
            })
        }
        Some("import-zizmor") => {
            let (mut repo, mut commit, mut report, mut provenance) = (None, None, None, None);
            while let Some(flag) = options.next() {
                let value = options.next().ok_or("missing option value")?;
                if value.is_empty() || value.to_string_lossy().starts_with("--") {
                    return Err("invalid option value");
                }
                match flag.to_str() {
                    Some("--repo") if repo.is_none() => repo = Some(PathBuf::from(value)),
                    Some("--commit") if commit.is_none() => {
                        let sha = value.into_string().map_err(|_| "commit must be UTF-8")?;
                        if !is_valid_commit_sha(&sha) {
                            return Err("commit must be full lowercase SHA");
                        }
                        commit = Some(sha);
                    }
                    Some("--report") if report.is_none() => report = Some(PathBuf::from(value)),
                    Some("--provenance") if provenance.is_none() => {
                        provenance = Some(PathBuf::from(value))
                    }
                    _ => return Err("unknown or duplicate import option"),
                }
            }
            Ok(Invocation::ImportZizmor {
                repo: repo.ok_or("--repo required")?,
                commit: commit.ok_or("--commit required")?,
                report: report.ok_or("--report required")?,
                provenance,
            })
        }
        Some("verify-source") => {
            let mut repo = None;
            let mut report = None;
            while let Some(flag) = options.next() {
                let value = options.next().ok_or("missing option value")?;
                if value.is_empty() || value.to_string_lossy().starts_with("--") {
                    return Err("missing or invalid option value");
                }
                match flag.to_str() {
                    Some("--repo") if repo.is_none() => repo = Some(PathBuf::from(value)),
                    Some("--report") if report.is_none() => report = Some(PathBuf::from(value)),
                    _ => return Err("unknown or duplicate source option"),
                }
            }
            Ok(Invocation::VerifySource {
                repo: repo.ok_or("--repo required")?,
                report: report.ok_or("--report required")?,
            })
        }
        Some("verify-report") => {
            let flag = options.next().ok_or("--report required")?;
            let value = options.next().ok_or("--report required")?;
            if flag != OsStr::new("--report")
                || value.is_empty()
                || value.to_string_lossy().starts_with("--")
                || options.next().is_some()
            {
                return Err("expected exactly --report FILE");
            }
            Ok(Invocation::Verify {
                report: PathBuf::from(value),
            })
        }
        Some("observe-github-ci") => parse_github_ci_args(options, false),
        Some("import-github-ci") => parse_github_ci_args(options, true),
        Some("verify-ci-evidence") => {
            let flag = options.next().ok_or("--evidence required")?;
            let value = options.next().ok_or("--evidence required")?;
            if flag != OsStr::new("--evidence")
                || value.is_empty()
                || value.to_string_lossy().starts_with("--")
                || options.next().is_some()
            {
                return Err("expected exactly --evidence FILE");
            }
            Ok(Invocation::VerifyCiEvidence {
                evidence: PathBuf::from(value),
            })
        }
        _ => Err("unknown command or extra arguments"),
    }
}

fn parse_github_ci_args(
    mut options: impl Iterator<Item = OsString>,
    is_import: bool,
) -> Result<Invocation, &'static str> {
    let mut bundle: Option<PathBuf> = None;
    let mut repository: Option<String> = None;
    let mut expected_repo_id: Option<u64> = None;
    let mut commit_sha: Option<String> = None;
    let mut workflow_path: Option<String> = None;
    let mut expected_workflow_id: Option<u64> = None;
    let mut expected_run_id: Option<u64> = None;
    let mut expected_attempt: Option<u64> = None;
    let mut required_jobs: Vec<String> = Vec::new();
    let mut required_steps: Vec<RequiredStepSpec> = Vec::new();
    let mut allow_private = false;
    let mut token_env: Option<String> = None;

    while let Some(flag) = options.next() {
        let Some(flag_str) = flag.to_str() else {
            return Err("non-UTF-8 option");
        };
        if flag_str == "--allow-private" {
            if allow_private {
                return Err("duplicate --allow-private");
            }
            allow_private = true;
            continue;
        }
        let value = options.next().ok_or("missing option value")?;
        if value.is_empty() || value.to_string_lossy().starts_with("--") {
            return Err("missing or invalid option value");
        }
        match flag_str {
            "--bundle" if is_import && bundle.is_none() => bundle = Some(PathBuf::from(value)),
            "--repository" if repository.is_none() => {
                let name = value
                    .into_string()
                    .map_err(|_| "repository must be UTF-8")?;
                if !valid_repository(&name) {
                    return Err("repository must be OWNER/REPO");
                }
                repository = Some(name);
            }
            "--repo-id" if expected_repo_id.is_none() => {
                expected_repo_id = Some(parse_positive_u64(value)?);
            }
            "--commit" if commit_sha.is_none() => {
                let sha = value.into_string().map_err(|_| "commit must be UTF-8")?;
                if sha.len() != 40 || !is_valid_commit_sha(&sha) {
                    return Err("commit must be full 40-char lowercase SHA-1");
                }
                commit_sha = Some(sha);
            }
            "--workflow" if workflow_path.is_none() => {
                workflow_path = Some(value.into_string().map_err(|_| "workflow must be UTF-8")?);
            }
            "--workflow-id" if expected_workflow_id.is_none() => {
                expected_workflow_id = Some(parse_positive_u64(value)?);
            }
            "--run-id" if expected_run_id.is_none() => {
                expected_run_id = Some(parse_positive_u64(value)?);
            }
            "--attempt" if expected_attempt.is_none() => {
                expected_attempt = Some(parse_positive_u64(value)?);
            }
            "--require-job" => {
                let name = value.into_string().map_err(|_| "job name must be UTF-8")?;
                required_jobs.push(name);
            }
            "--require-step" => {
                let raw = value.into_string().map_err(|_| "step spec must be UTF-8")?;
                let (job_name, step_name) = raw
                    .split_once("::")
                    .ok_or("--require-step must use JOB_NAME::STEP_NAME")?;
                if job_name.is_empty() || step_name.is_empty() {
                    return Err("--require-step must use non-empty JOB_NAME::STEP_NAME");
                }
                required_steps.push(RequiredStepSpec {
                    job_name: job_name.to_owned(),
                    step_name: step_name.to_owned(),
                });
            }
            "--token-env" if !is_import && token_env.is_none() => {
                token_env = Some(value.into_string().map_err(|_| "token env must be UTF-8")?);
            }
            _ => return Err("unknown or duplicate GitHub CI option"),
        }
    }

    let request = CiEvidenceRequest {
        repository: repository.ok_or("--repository required")?,
        expected_repo_id,
        commit_sha: commit_sha.ok_or("--commit required")?,
        workflow_path: workflow_path.ok_or("--workflow required")?,
        expected_workflow_id,
        expected_run_id,
        expected_attempt,
        required_jobs,
        required_steps,
        allow_private,
    };
    request
        .validate()
        .map_err(|_| "invalid GitHub CI request parameters")?;

    if is_import {
        Ok(Invocation::ImportGithubCi {
            bundle: bundle.ok_or("--bundle required")?,
            request,
        })
    } else {
        Ok(Invocation::ObserveGithubCi { request, token_env })
    }
}

fn parse_positive_u64(value: OsString) -> Result<u64, &'static str> {
    let s = value
        .into_string()
        .map_err(|_| "numeric option must be UTF-8")?;
    let n = s
        .parse::<u64>()
        .map_err(|_| "numeric option must be a positive integer")?;
    if n == 0 {
        return Err("numeric option must be greater than zero");
    }
    Ok(n)
}

fn valid_repository(name: &str) -> bool {
    let Some((owner, repo)) = name.split_once('/') else {
        return false;
    };
    fn component(s: &str, max: usize) -> bool {
        !s.is_empty()
            && s.len() <= max
            && s != "."
            && s != ".."
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    }
    component(owner, 100) && component(repo, 100)
}

fn explicit_repo(path: &Path) -> io::Result<PathBuf> {
    let path = fs::canonicalize(path)?;
    if !path.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected repository directory",
        ));
    }
    // Do not let Git discover a parent repository implicitly.
    let marker = path.join(".git");
    let worktree = marker.is_dir() || marker.is_file();
    let bare =
        path.join("HEAD").is_file() && path.join("objects").is_dir() && path.join("refs").is_dir();
    if !worktree && !bare {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected explicit Git root",
        ));
    }
    Ok(path)
}

#[cfg(unix)]
fn read_report(path: &Path) -> io::Result<String> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    // O_NONBLOCK prevents a FIFO replacement from blocking open; O_NOFOLLOW
    // rejects symlink inputs. Validate the opened descriptor, not a prior stat.
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > MAX_REPORT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected bounded regular report file",
        ));
    }
    let mut bytes = Vec::new();
    file.take(MAX_REPORT_BYTES + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_REPORT_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "report exceeds byte budget",
        ));
    }
    String::from_utf8(bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "report is not UTF-8"))
}

#[cfg(not(unix))]
fn read_report(_: &Path) -> io::Result<String> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "bounded report input unavailable on this platform",
    ))
}

fn printable_markdown(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        if c.is_control() && c != '\n' {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

fn run(invocation: Invocation, out: &mut impl Write, err: &mut impl Write) -> u8 {
    let result = match invocation {
        Invocation::Help => out.write_all(USAGE.as_bytes()).map(|_| 0),
        Invocation::Version => writeln!(
            out,
            "vorhem-assurance {}\nprofile: {}\nschema: {}\nrule-pack: {}",
            env!("CARGO_PKG_VERSION"),
            PROFILE_ID,
            REPORT_SCHEMA_ID,
            RULE_PACK_VERSION
        )
        .map(|_| 0),
        Invocation::Scan {
            repo,
            commit,
            repository,
            format,
        } => {
            if !cfg!(unix) {
                let _ = writeln!(
                    err,
                    "Scan unavailable: bounded platform adapter not implemented."
                );
                return 2;
            }
            let Ok(repo_path) = explicit_repo(&repo) else {
                let _ = writeln!(err, "Invalid local Git repository root.");
                return 2;
            };
            let report = scan_repository(&ScanOptions {
                repo_path,
                commit_sha: commit,
                repo_name_override: Some(repository),
                repository_id: None,
                limits: ResourceLimits::default(),
            });
            let Ok(json) = serde_json::to_string_pretty(&report) else {
                let _ = writeln!(err, "Report serialization failed.");
                return 4;
            };
            if (json.len() as u64).saturating_add(1) > MAX_REPORT_BYTES
                || validate_report_str(&json).is_err()
            {
                let _ = writeln!(err, "Generated report failed bounded validation.");
                return 4;
            }
            let code = match report.assessment.status {
                AssessmentStatus::Completed => {
                    if report.rules.iter().any(|r| {
                        matches!(
                            r.outcome,
                            RuleOutcome::Fail | RuleOutcome::Partial | RuleOutcome::Unverified
                        )
                    }) {
                        1
                    } else {
                        0
                    }
                }
                _ => 3,
            };
            let body = if format == Format::Json {
                json
            } else {
                printable_markdown(&render_markdown(&report))
            };
            if (body.len() as u64).saturating_add(1) > MAX_REPORT_BYTES {
                let _ = writeln!(err, "Report exceeds output byte budget.");
                return 4;
            }
            writeln!(out, "{body}").map(|_| code)
        }
        Invocation::ImportZizmor {
            repo,
            commit,
            report,
            provenance,
        } => {
            let Ok(repo) = explicit_repo(&repo) else {
                let _ = writeln!(err, "Invalid local Git repository root.");
                return 2;
            };
            let Ok(raw) = read_report(&report) else {
                let _ = writeln!(err, "Cannot read bounded regular UTF-8 SARIF.");
                return 2;
            };
            let Ok(provenance) = provenance.as_ref().map(|p| read_report(p)).transpose() else {
                let _ = writeln!(err, "Cannot read bounded regular UTF-8 provenance.");
                return 2;
            };
            match import_zizmor(
                &repo,
                &commit,
                &raw,
                provenance.as_deref(),
                &ResourceLimits::default(),
            ) {
                Ok(evidence) => {
                    let Ok(json) = serde_json::to_string_pretty(&evidence) else {
                        return 4;
                    };
                    if json.len() as u64 + 1 > MAX_REPORT_BYTES {
                        return 4;
                    }
                    // Import can never independently establish execution or coverage.
                    writeln!(out, "{json}").map(|_| 3)
                }
                Err(ImportError::Incomplete) => {
                    let _ = writeln!(err, "EXTERNAL_EVIDENCE_INCOMPLETE");
                    return 3;
                }
                Err(ImportError::Mismatch) => {
                    let _ = writeln!(err, "EXTERNAL_EVIDENCE_MISMATCH");
                    return 4;
                }
                Err(ImportError::Invalid) => {
                    let _ = writeln!(err, "INVALID_EXTERNAL_EVIDENCE");
                    return 4;
                }
            }
        }
        Invocation::VerifySource { repo, report } => {
            if !cfg!(unix) {
                let _ = writeln!(err, "Source verification unavailable on this platform.");
                return 2;
            }
            let Ok(repo) = explicit_repo(&repo) else {
                let _ = writeln!(err, "Invalid local Git repository root.");
                return 2;
            };
            let Ok(raw) = read_report(&report) else {
                let _ = writeln!(err, "Cannot read bounded regular UTF-8 report.");
                return 2;
            };
            match verify_source_report(&repo,&raw,&ResourceLimits::default()) {
                Ok(v)=>writeln!(out,"SOURCE_EVIDENCE_MATCH ({} evidence records; {} tracked paths; {} file paths; {} content hashes; rule verdict truth not verified)",v.evidence_records,v.tracked_paths,v.file_paths_checked,v.hashed_paths_checked).map(|_|0),
                Err(SourceVerificationError::Incomplete)=>{let _=writeln!(err,"SOURCE_VERIFICATION_INCOMPLETE");return 3;}
                Err(SourceVerificationError::InvalidReport)=>{let _=writeln!(err,"INVALID_REPORT");return 4;}
                Err(SourceVerificationError::SourceMismatch)=>{let _=writeln!(err,"SOURCE_EVIDENCE_MISMATCH");return 4;}
            }
        }
        Invocation::Verify { report } => {
            let raw = match read_report(&report) {
                Ok(raw) => raw,
                Err(e) => {
                    let _ = writeln!(
                        err,
                        "Cannot read bounded regular UTF-8 report ({}).",
                        if e.kind() == io::ErrorKind::InvalidData {
                            "invalid input"
                        } else {
                            "I/O or unsupported input"
                        }
                    );
                    return 2;
                }
            };
            match validate_report_str(&raw) {
                Ok(r) => writeln!(out,"VALID_REPORT (structure and integrity only; assessment status: {:?}; no independent verdict verification)", r.assessment.status).map(|_| 0),
                Err(errors) => {
                    // Report content and arbitrary validator paths/messages are not
                    // echoed on stderr. Emit only the diagnostic class and count.
                    let code = errors.first().map(|e|format!("{:?}",e.code)).unwrap_or_else(||"Unknown".into());
                    let _ = writeln!(err,"INVALID_REPORT ({code}; {} diagnostic(s))",errors.len());
                    return 4;
                }
            }
        }
        Invocation::ObserveGithubCi { request, token_env } => {
            if !cfg!(unix) {
                let _ = writeln!(err, "CI_EVIDENCE_UNSUPPORTED_PLATFORM");
                return 2;
            }
            let limits = CiEvidenceLimits::default();
            let transport = match token_env.as_deref() {
                None => CurlTransport::public_unauthenticated(&limits),
                Some(var_name) => match CurlTransport::from_explicit_token_env(var_name, &limits) {
                    Ok(t) => t,
                    Err(e) => {
                        let _ = writeln!(err, "{}", e.error_code());
                        return e.cli_exit_code();
                    }
                },
            };
            match observe_github_ci(&transport, &request, &limits) {
                Ok(record) => {
                    let Ok(json) = serde_json::to_string_pretty(&record) else {
                        let _ = writeln!(err, "CI_EVIDENCE_INTEGRITY_ERROR");
                        return 4;
                    };
                    if (json.len() as u64).saturating_add(1) > MAX_REPORT_BYTES
                        || verify_ci_evidence_str(&json).is_err()
                    {
                        let _ = writeln!(err, "CI_EVIDENCE_INTEGRITY_ERROR");
                        return 4;
                    }
                    writeln!(out, "{json}").map(|_| 0)
                }
                Err(e) => {
                    let _ = writeln!(err, "{}", e.error_code());
                    return e.cli_exit_code();
                }
            }
        }
        Invocation::ImportGithubCi { bundle, request } => {
            let Ok(raw) = read_report(&bundle) else {
                let _ = writeln!(err, "Cannot read bounded regular UTF-8 CI bundle.");
                return 2;
            };
            let limits = CiEvidenceLimits::default();
            match import_github_ci_bundle(&raw, &request, &limits) {
                Ok(record) => {
                    let Ok(json) = serde_json::to_string_pretty(&record) else {
                        let _ = writeln!(err, "CI_EVIDENCE_INTEGRITY_ERROR");
                        return 4;
                    };
                    if (json.len() as u64).saturating_add(1) > MAX_REPORT_BYTES
                        || verify_ci_evidence_str(&json).is_err()
                    {
                        let _ = writeln!(err, "CI_EVIDENCE_INTEGRITY_ERROR");
                        return 4;
                    }
                    // Unauthenticated imported JSON can never exit 0 or prove API origin.
                    writeln!(out, "{json}").map(|_| 3)
                }
                Err(e) => {
                    let _ = writeln!(err, "{}", e.error_code());
                    return e.cli_exit_code();
                }
            }
        }
        Invocation::VerifyCiEvidence { evidence } => {
            let Ok(raw) = read_report(&evidence) else {
                let _ = writeln!(err, "Cannot read bounded regular UTF-8 CI evidence.");
                return 2;
            };
            match verify_ci_evidence_str(&raw) {
                Ok(v) => match v.origin {
                    EvidenceOrigin::GithubApiLiveObservation => writeln!(
                        out,
                        "VALID_CI_EVIDENCE (integrity and contract structure only; origin: GITHUB_API_LIVE_OBSERVATION; status: OBSERVED_CI_PASS; repo: {}#{}; commit: {}; run: {}#{}; does not prove whole-software correctness)",
                        v.repository_full_name, v.repository_id, v.commit_sha, v.run_id, v.run_attempt
                    )
                    .map(|_| 0),
                    EvidenceOrigin::ImportedUnauthenticatedJson => writeln!(
                        out,
                        "VALID_UNAUTHENTICATED_CI_IMPORT (integrity and contract structure only; origin: IMPORTED_UNAUTHENTICATED_JSON; status: UNVERIFIED; API origin UNVERIFIED; repo: {}#{}; commit: {}; run: {}#{}; does not prove whole-software correctness)",
                        v.repository_full_name, v.repository_id, v.commit_sha, v.run_id, v.run_attempt
                    )
                    .map(|_| 3),
                },
                Err(e) => {
                    let _ = writeln!(err, "{}", e.error_code());
                    return e.cli_exit_code();
                }
            }
        }
    };
    match result {
        Ok(code) => code,
        Err(_) => {
            let _ = writeln!(err, "Output write failed.");
            2
        }
    }
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let mut out = io::stdout().lock();
    let mut err = io::stderr().lock();
    match parse(args) {
        Ok(invocation) => ExitCode::from(run(invocation, &mut out, &mut err)),
        Err(msg) => {
            let _ = writeln!(err, "Usage error: {msg}. Run --help.");
            ExitCode::from(2)
        }
    }
}
