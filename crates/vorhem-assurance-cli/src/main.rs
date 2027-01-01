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

const MAX_REPORT_BYTES: u64 = 16 * 1024 * 1024;
const USAGE: &str = "Vorhem Assurance Core (offline candidate)\n\nUsage:\n  vorhem-assurance version\n  vorhem-assurance scan --repo PATH --commit SHA --repository OWNER/REPO [--format json|markdown]\n  vorhem-assurance verify-report --report FILE\n  vorhem-assurance verify-source --repo PATH --report FILE\n  vorhem-assurance import-zizmor --repo PATH --commit SHA --report FILE [--provenance FILE]\n\nScan reads a local Git repository at a complete immutable SHA and writes a report to stdout.\nVerify-report checks structure and integrity; verify-source also compares evidence to a local commit. Neither proves rule truth.\nImport-zizmor writes separate advisory evidence; admitted records always exit 3 (UNVERIFIED).\nExit codes: 0 no adverse scan results / valid report; 1 adverse completed scan;\n            2 usage or I/O error; 3 incomplete or limited scan/source check; 4 invalid report/source mismatch.\n";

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
        _ => Err("unknown command or extra arguments"),
    }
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
