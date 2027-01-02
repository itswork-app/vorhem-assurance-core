use super::{make_rule, EvalContext};
use crate::collector::{BlobReadOutcome, TreeEntry};
use crate::model::{
    EvidenceDisposition, FactValue, ParserStatus, RuleOutcome, RuleResult, Severity, SourceLocator,
    ToolIdentity, SCANNER_VERSION,
};
use crate::parsers::dart_pub::bounded_dart_test_args;
use crate::parsers::yaml_safe::{
    parse_yaml_with_workflow_budget, LocatedNode, YamlNode, YamlParseReport,
    YAML_WORKFLOW_BUDGET_ERROR,
};
use std::collections::BTreeMap;

pub struct ParsedWorkflow {
    pub entry: TreeEntry,
    pub content_sha256: Option<String>,
    pub byte_length: Option<u64>,
    pub report: Option<YamlParseReport>,
    pub read_error: Option<String>,
}

/// Cumulative consumed YAML events across the workflow trees retained together.
/// Not a byte/RSS ceiling or a cap on an upstream tokenization call.
pub(crate) const MAX_WORKFLOW_YAML_EVENTS: usize = 500_000;

fn exhausted_workflows(ctx: &mut EvalContext<'_>, rejected: ParsedWorkflow) -> Vec<ParsedWorkflow> {
    ctx.resource_exhausted = true;
    ctx.extra_errors.push(format!(
        "INPUT_LIMIT_EXCEEDED: {YAML_WORKFLOW_BUDGET_ERROR}"
    ));
    // No successful prefix survives the budget failure. Keep only a rejection
    // for direct rule evaluators; the assessment engine withholds all dependents.
    vec![rejected]
}

pub fn load_workflows(ctx: &mut EvalContext<'_>) -> Vec<ParsedWorkflow> {
    let wf_entries: Vec<TreeEntry> = ctx
        .inventory
        .ordered_paths
        .iter()
        .filter(|p| is_workflow_path(p))
        .filter_map(|p| ctx.inventory.entries_by_path.get(p).cloned())
        .collect();

    let mut out = Vec::new();
    let mut remaining = MAX_WORKFLOW_YAML_EVENTS;
    for entry in wf_entries {
        if remaining == 0 {
            drop(out);
            return exhausted_workflows(
                ctx,
                ParsedWorkflow {
                    entry,
                    content_sha256: None,
                    byte_length: None,
                    report: None,
                    read_error: Some(YAML_WORKFLOW_BUDGET_ERROR.to_string()),
                },
            );
        }
        match ctx.read_blob(&entry) {
            BlobReadOutcome::Ok {
                bytes,
                content_sha256,
                byte_length,
                ..
            } => {
                ctx.mark_parsed(&entry);
                let text = String::from_utf8_lossy(&bytes);
                let parsed = parse_yaml_with_workflow_budget(&text, ctx.limits, &mut remaining);
                if parsed.error_code.as_deref() == Some(YAML_WORKFLOW_BUDGET_ERROR) {
                    drop(out);
                    return exhausted_workflows(
                        ctx,
                        ParsedWorkflow {
                            entry,
                            content_sha256: Some(content_sha256),
                            byte_length: Some(byte_length),
                            report: Some(parsed),
                            read_error: None,
                        },
                    );
                }
                out.push(ParsedWorkflow {
                    entry,
                    content_sha256: Some(content_sha256),
                    byte_length: Some(byte_length),
                    report: Some(parsed),
                    read_error: None,
                });
            }
            BlobReadOutcome::LfsPointer { .. } => {
                out.push(ParsedWorkflow {
                    entry,
                    content_sha256: None,
                    byte_length: None,
                    report: None,
                    read_error: Some("Git LFS pointer excluded".to_string()),
                });
            }
            BlobReadOutcome::LimitExceeded { reason } | BlobReadOutcome::Error { reason, .. } => {
                out.push(ParsedWorkflow {
                    entry,
                    content_sha256: None,
                    byte_length: None,
                    report: None,
                    read_error: Some(reason),
                });
            }
        }
    }
    out
}

fn is_workflow_path(path: &str) -> bool {
    let Some(rest) = path.strip_prefix(".github/workflows/") else {
        return false;
    };
    !rest.contains('/') && (rest.ends_with(".yml") || rest.ends_with(".yaml"))
}

fn workflow_is_valid_yaml(wf: &ParsedWorkflow) -> bool {
    matches!(
        &wf.report,
        Some(r) if r.status == ParserStatus::Success && !r.duplicate_keys && r.root.is_some()
    )
}

fn record_bad_workflow(ctx: &mut EvalContext<'_>, rule_id: &str, wf: &ParsedWorkflow) -> String {
    let strict_tag = matches!(
        rule_id,
        "AIVOGT-REPO-006"
            | "AIVOGT-REPO-007"
            | "AIVOGT-REPO-008"
            | "AIVOGT-REPO-009"
            | "AIVOGT-REPO-010"
    ) && wf
        .report
        .as_ref()
        .is_some_and(|r| r.explicit_tags && r.status == ParserStatus::Success);
    let (status, reason) = if strict_tag {
        (
            ParserStatus::Unsupported,
            "YAML_EXPLICIT_TAG_UNSUPPORTED".into(),
        )
    } else {
        match (&wf.report, &wf.read_error) {
            (Some(r), _) => (
                r.status,
                r.error_code
                    .clone()
                    .unwrap_or_else(|| "YAML_PARSE_ERROR".to_string()),
            ),
            (None, Some(e)) => (ParserStatus::Failed, e.clone()),
            (None, None) => (ParserStatus::Failed, "WORKFLOW_READ_ERROR".to_string()),
        }
    };
    let mut facts = BTreeMap::new();
    facts.insert("path".to_string(), FactValue::String(wf.entry.path.clone()));
    facts.insert("parse_ok".to_string(), FactValue::Bool(false));
    ctx.record_file_evidence(
        rule_id,
        &wf.entry,
        "scanner.parser_result",
        SourceLocator {
            path: Some(wf.entry.path.clone()),
            line_start: Some(1),
            line_end: None,
            field: None,
            stage: None,
        },
        wf.content_sha256.clone(),
        wf.byte_length,
        Some(ToolIdentity {
            id: "aivogt-yaml-safe".to_string(),
            version: SCANNER_VERSION.to_string(),
        }),
        status,
        EvidenceDisposition::Rejected,
        vec![reason],
        facts,
    )
}

/// AIVOGT-REPO-006: CI workflow presence and test-command declaration.
pub fn eval_repo_006(ctx: &mut EvalContext<'_>, workflows: &[ParsedWorkflow]) -> RuleResult {
    let rule_id = "AIVOGT-REPO-006";
    let lim = vec![
        "Test command declarations do not prove tests ran, passed, or achieved coverage."
            .to_string(),
    ];

    let excluded_workflow = ctx.inventory.excluded_paths.iter().any(|p| {
        p.split_once(':')
            .is_some_and(|(_, path)| is_workflow_path(&path.to_ascii_lowercase()))
    });
    let conflicting_workflow = ctx
        .inventory
        .case_collisions
        .iter()
        .any(|p| is_workflow_path(&p.to_ascii_lowercase()));
    if excluded_workflow || conflicting_workflow {
        let ev = ctx.record_inventory_evidence(
            rule_id,
            EvidenceDisposition::Insufficient,
            vec![
                "Excluded or case-conflicting workflow candidates prevent complete selection."
                    .into(),
            ],
            BTreeMap::new(),
        );
        return make_rule(
            rule_id,
            RuleOutcome::Unverified,
            Severity::Medium,
            "CI_WORKFLOW_UNVERIFIED",
            vec![ev],
            lim,
            vec!["Use readable regular tracked workflow candidates without case aliases.".into()],
        );
    }
    if workflows.is_empty() {
        if !ctx.inventory.discovery_complete {
            let ev = ctx.record_inventory_evidence(
                rule_id,
                EvidenceDisposition::Insufficient,
                vec!["Incomplete inventory prevents workflow absence assertion.".to_string()],
                BTreeMap::new(),
            );
            return make_rule(
                rule_id,
                RuleOutcome::Unverified,
                Severity::Medium,
                "CI_WORKFLOW_UNVERIFIED",
                vec![ev],
                lim,
                vec!["Complete inventory required.".to_string()],
            );
        }
        let mut facts = BTreeMap::new();
        facts.insert("workflow_count".to_string(), FactValue::Int(0));
        let ev =
            ctx.record_inventory_evidence(rule_id, EvidenceDisposition::Accepted, vec![], facts);
        let rule = make_rule(
            rule_id,
            RuleOutcome::Fail,
            Severity::Medium,
            "CI_WORKFLOW_ABSENT",
            vec![ev],
            lim,
            vec![],
        );
        ctx.push_finding(
            &rule,
            "No CI workflow files found",
            "Complete inventory confirmed no .github/workflows/*.yml or *.yaml files exist.",
            "Add a read-only GitHub Actions workflow under .github/workflows/ declaring automated test execution.",
        );
        return rule;
    }

    let mut refs = Vec::new();
    let mut matched_test_count = 0usize;
    let mut parsed_ok_count = 0usize;
    let mut bad_count = 0usize;

    for wf in workflows {
        if !workflow_is_valid_yaml(wf) || wf.report.as_ref().is_some_and(|r| r.explicit_tags) {
            bad_count += 1;
            refs.push(record_bad_workflow(ctx, rule_id, wf));
            continue;
        }
        parsed_ok_count += 1;
        let root = wf.report.as_ref().unwrap().root.as_ref().unwrap();
        let mut wf_matches = Vec::new();

        if let Some(jobs) = root.node.get("jobs").and_then(|j| j.node.as_map()) {
            for (job_id, job_node) in jobs {
                if let Some(steps) = job_node.node.get("steps").and_then(|s| s.node.as_seq()) {
                    for (step_idx, step_node) in steps.iter().enumerate() {
                        if let Some(run_node) = step_node.node.get("run") {
                            if let Some(cmd) = run_node.node.as_str() {
                                if let Some(pat_id) = match_test_command(cmd) {
                                    wf_matches.push((
                                        job_id.clone(),
                                        step_idx,
                                        run_node.line,
                                        pat_id,
                                    ));
                                }
                            }
                        }
                    }
                }
            }
        }

        if wf_matches.is_empty() {
            let mut facts = BTreeMap::new();
            facts.insert(
                "workflow_path".to_string(),
                FactValue::String(wf.entry.path.clone()),
            );
            facts.insert("test_declared".to_string(), FactValue::Bool(false));
            refs.push(ctx.record_file_evidence(
                rule_id,
                &wf.entry,
                "scanner.parser_result",
                SourceLocator {
                    path: Some(wf.entry.path.clone()),
                    line_start: Some(root.line),
                    line_end: None,
                    field: Some("jobs".to_string()),
                    stage: None,
                },
                wf.content_sha256.clone(),
                wf.byte_length,
                Some(ToolIdentity {
                    id: "aivogt-yaml-safe".to_string(),
                    version: SCANNER_VERSION.to_string(),
                }),
                ParserStatus::Success,
                EvidenceDisposition::Accepted,
                vec![],
                facts,
            ));
        } else {
            for (job_id, step_idx, line, pat_id) in wf_matches {
                matched_test_count += 1;
                let mut facts = BTreeMap::new();
                facts.insert(
                    "workflow_path".to_string(),
                    FactValue::String(wf.entry.path.clone()),
                );
                facts.insert("job_locator".to_string(), FactValue::String(job_id.clone()));
                facts.insert("step_index".to_string(), FactValue::Int(step_idx as i64));
                facts.insert(
                    "pattern_id".to_string(),
                    FactValue::String(pat_id.to_string()),
                );
                facts.insert("test_declared".to_string(), FactValue::Bool(true));
                refs.push(ctx.record_file_evidence(
                    rule_id,
                    &wf.entry,
                    "scanner.parser_result",
                    SourceLocator {
                        path: Some(wf.entry.path.clone()),
                        line_start: Some(line),
                        line_end: Some(line),
                        field: Some(format!("jobs.{job_id}.steps[{step_idx}]")),
                        stage: None,
                    },
                    wf.content_sha256.clone(),
                    wf.byte_length,
                    Some(ToolIdentity {
                        id: "aivogt-yaml-safe".to_string(),
                        version: SCANNER_VERSION.to_string(),
                    }),
                    ParserStatus::Success,
                    EvidenceDisposition::Accepted,
                    vec![],
                    facts,
                ));
            }
        }
    }

    if matched_test_count > 0 && bad_count == 0 && ctx.inventory.discovery_complete {
        make_rule(
            rule_id,
            RuleOutcome::Pass,
            Severity::Medium,
            "CI_TEST_DECLARED",
            refs,
            lim,
            vec![],
        )
    } else if parsed_ok_count > 0 {
        let reason = if matched_test_count > 0 {
            "CI_WORKFLOW_UNVERIFIED"
        } else {
            "CI_WITHOUT_TEST_DECLARATION"
        };
        let rule = make_rule(
            rule_id,
            RuleOutcome::Partial,
            Severity::Medium,
            reason,
            refs,
            lim,
            vec!["No recognized declarative test command found, or one or more workflow files failed safe parsing.".to_string()],
        );
        ctx.push_finding(
            &rule,
            "CI workflows lack confirmed test declaration",
            "Workflows exist, but either no recognized test command was declared or some workflows failed safe parsing.",
            "Declare explicit test commands (e.g., cargo test, npm test, bun test, pytest, go test, flutter test, dart test) in a valid workflow step.",
        );
        rule
    } else {
        make_rule(
            rule_id,
            RuleOutcome::Unverified,
            Severity::Medium,
            "CI_WORKFLOW_UNVERIFIED",
            refs,
            lim,
            vec!["All workflow files failed safe parsing or discovery was incomplete.".to_string()],
        )
    }
}

fn match_test_command(cmd: &str) -> Option<&'static str> {
    let command = cmd.trim();
    // Only a single direct literal argv-like declaration is recoverable in this
    // static subset. Quoting, substitution, comments, scripts and operators
    // require shell semantics, which this scanner does not infer.
    if command.is_empty()
        || !command.bytes().all(|c| {
            c.is_ascii_alphanumeric()
                || matches!(
                    c,
                    b' ' | b'\t' | b'_' | b'-' | b'.' | b'/' | b':' | b'=' | b',' | b'+'
                )
        })
    {
        return None;
    }
    let words: Vec<_> = command.split_ascii_whitespace().collect();
    let patterns: &[(&[&str], &str)] = &[
        (&["cargo", "test"], "cargo_test"),
        (&["cargo", "nextest", "run"], "cargo_nextest"),
        (&["npm", "test"], "npm_test"),
        (&["npm", "run", "test"], "npm_run_test"),
        (&["pnpm", "test"], "pnpm_test"),
        (&["pnpm", "run", "test"], "pnpm_run_test"),
        (&["yarn", "test"], "yarn_test"),
        (&["bun", "test"], "bun_test"),
        (&["bun", "run", "test"], "bun_run_test"),
        (&["pytest"], "pytest"),
        (&["python", "-m", "pytest"], "python_pytest"),
        (&["python", "-m", "unittest"], "python_unittest"),
        (&["go", "test"], "go_test"),
        (&["vitest"], "vitest"),
        (&["jest"], "jest"),
        (&["mvn", "test"], "mvn_test"),
        (&["gradle", "test"], "gradle_test"),
        (&["./gradlew", "test"], "gradlew_test"),
        (&["dotnet", "test"], "dotnet_test"),
        (&["bundle", "exec", "rspec"], "rspec"),
        (&["phpunit"], "phpunit"),
        (&["ctest"], "ctest"),
        (&["flutter", "test"], "flutter_test"),
        (&["dart", "test"], "dart_test"),
    ];
    let (prefix, id) = patterns
        .iter()
        .find(|(prefix, _)| words.starts_with(prefix))?;
    let args = &words[prefix.len()..];
    if args.len() > 128 {
        return None;
    }
    let supported = match *id {
        "bun_test" | "bun_run_test" => args.is_empty(),
        "flutter_test" | "dart_test" => bounded_dart_test_args(args, *id == "flutter_test"),
        "go_test" => bounded_test_args(
            args,
            &[
                "-v",
                "-race",
                "-cover",
                "-short",
                "-failfast",
                "-json",
                "-fullpath",
            ],
            &[
                "-count",
                "-timeout",
                "-run",
                "-skip",
                "-parallel",
                "-coverprofile",
                "-covermode",
                "-cpu",
            ],
            true,
            false,
        ),
        "ctest" => bounded_test_args(
            args,
            &[
                "--output-on-failure",
                "-V",
                "--verbose",
                "-VV",
                "--extra-verbose",
                "-Q",
                "--quiet",
                "--stop-on-failure",
            ],
            &[
                "--test-dir",
                "-C",
                "--build-config",
                "-R",
                "--tests-regex",
                "-E",
                "--exclude-regex",
                "-L",
                "--label-regex",
                "-LE",
                "--label-exclude",
                "--timeout",
            ],
            false,
            true,
        ),
        "pytest" | "python_pytest" => bounded_test_args(
            args,
            &[
                "-q",
                "-qq",
                "-v",
                "-vv",
                "-vvv",
                "-x",
                "-s",
                "--disable-warnings",
                "--strict-markers",
                "--strict-config",
                "--no-header",
                "--no-summary",
            ],
            &[
                "--maxfail",
                "--tb",
                "--capture",
                "-k",
                "-m",
                "--junitxml",
                "--junit-xml",
            ],
            true,
            false,
        ),
        // Other tool profiles keep their previous declaration-only recognition.
        _ => !args.iter().any(|w| {
            let option = w.split_once('=').map_or(*w, |(name, _)| name);
            matches!(
                option,
                "--help"
                    | "--version"
                    | "--no-run"
                    | "--list"
                    | "--dry-run"
                    | "--collect-only"
                    | "-h"
                    | "-V"
            )
        }),
    };
    supported.then_some(*id)
}

// Explicit limited option subsets; unrecognized switches or pass-through
// delimiters are not affirmative evidence. This is not full CLI validation,
// configuration resolution, proof of selected tests, or execution evidence.
fn bounded_test_args(
    args: &[&str],
    flags: &[&str],
    values: &[&str],
    positional: bool,
    ctest_parallel: bool,
) -> bool {
    let mut args = args.iter().copied().peekable();
    while let Some(arg) = args.next() {
        if !arg.starts_with('-') {
            if !positional || arg.is_empty() {
                return false;
            }
            continue;
        }
        if flags.contains(&arg) {
            continue;
        }
        let (name, inline) = arg
            .split_once('=')
            .map_or((arg, None), |(n, v)| (n, Some(v)));
        if ctest_parallel {
            // CTest >= 3.29 allows an omitted or zero parallel level. Do
            // not consume a following switch: it must be checked normally.
            let valid_count = |n: &str| {
                // CTest 3.29's cmStrToULong permits a single leading plus.
                // Match only the admitted literal digits and a bounded u64.
                let digits = n.strip_prefix('+').unwrap_or(n);
                !digits.is_empty()
                    && digits.bytes().all(|c| c.is_ascii_digit())
                    && digits.parse::<u64>().is_ok()
            };
            if matches!(name, "-j" | "--parallel") {
                // 3.29 parses separate levels and compact -jN, not equals
                // forms. -j=N is invalid; --parallel=N may be ignored by
                // CTest, which does not establish a supported declaration.
                if inline.is_some() {
                    return false;
                }
                let count = args.next_if(|next| !next.starts_with('-'));
                if count.is_some_and(|n| !valid_count(n)) {
                    return false;
                }
                continue;
            }
            // The compact -jN spelling remains supported.
            if arg.strip_prefix("-j").is_some_and(valid_count) {
                continue;
            }
        }
        if !values.contains(&name) {
            return false;
        }
        let Some(value) = inline.or_else(|| args.next()) else {
            return false;
        };
        if value.is_empty() || value.starts_with('-') {
            return false;
        }
        // Go's explicit zero repeat count declares no test execution.
        if name == "-count" && !value.parse::<u64>().is_ok_and(|n| n > 0) {
            return false;
        }
    }
    true
}

fn workflow_selection_ambiguous(ctx: &EvalContext<'_>) -> bool {
    ctx.inventory.excluded_paths.iter().any(|p| {
        p.split_once(':')
            .is_some_and(|(_, path)| is_workflow_path(&path.to_ascii_lowercase()))
    }) || ctx
        .inventory
        .case_collisions
        .iter()
        .any(|p| is_workflow_path(&p.to_ascii_lowercase()))
}

fn strict_workflow_yaml(wf: &ParsedWorkflow) -> bool {
    workflow_is_valid_yaml(wf) && !wf.report.as_ref().is_some_and(|r| r.explicit_tags)
}

fn workflow_jobs(root: &LocatedNode) -> Option<&[(String, LocatedNode)]> {
    let jobs = root.node.get("jobs")?.node.as_map()?;
    (!jobs.is_empty() && jobs.iter().all(|(_, job)| job.node.as_map().is_some())).then_some(jobs)
}

fn record_unclassified_workflow(
    ctx: &mut EvalContext<'_>,
    rule_id: &str,
    wf: &ParsedWorkflow,
    field: &str,
    line: u64,
) -> String {
    let mut facts = BTreeMap::new();
    facts.insert(
        "workflow_path".into(),
        FactValue::String(wf.entry.path.clone()),
    );
    ctx.record_file_evidence(
        rule_id,
        &wf.entry,
        "scanner.parser_result",
        SourceLocator {
            path: Some(wf.entry.path.clone()),
            line_start: Some(line),
            line_end: Some(line),
            field: Some(field.into()),
            stage: None,
        },
        wf.content_sha256.clone(),
        wf.byte_length,
        Some(ToolIdentity {
            id: "aivogt-yaml-safe".into(),
            version: SCANNER_VERSION.into(),
        }),
        ParserStatus::Success,
        EvidenceDisposition::Insufficient,
        vec!["Workflow structure or reference outside supported literal profile.".into()],
        facts,
    )
}

fn accepted_failure_evidence(
    ctx: &EvalContext<'_>,
    refs: &mut Vec<String>,
    limitations: &mut Vec<String>,
) {
    let accepted: std::collections::HashSet<_> = ctx
        .evidence
        .iter()
        .filter(|e| e.disposition == EvidenceDisposition::Accepted)
        .map(|e| e.evidence_id.as_str())
        .collect();
    let before = refs.len();
    refs.retain(|id| accepted.contains(id.as_str()));
    if before != refs.len() {
        limitations.push("Other incomplete evidence remains in the report; the failure claim cites accepted declarations only.".into());
    }
}

/// AIVOGT-REPO-007: Explicit GitHub Actions token permissions.
pub fn eval_repo_007(ctx: &mut EvalContext<'_>, workflows: &[ParsedWorkflow]) -> RuleResult {
    let rule_id = "AIVOGT-REPO-007";
    let mut lim = vec!["Static workflow permission declarations do not prove effective repository/org runtime token policy.".to_string()];

    if workflow_selection_ambiguous(ctx) {
        let ev = ctx.record_inventory_evidence(
            rule_id,
            EvidenceDisposition::Insufficient,
            vec![
                "Excluded or case-conflicting workflow candidates prevent complete selection."
                    .into(),
            ],
            BTreeMap::new(),
        );
        return make_rule(
            rule_id,
            RuleOutcome::Unverified,
            Severity::High,
            "ACTIONS_PERMISSION_AMBIGUOUS",
            vec![ev],
            lim,
            vec!["Use readable regular tracked workflows without case aliases.".into()],
        );
    }
    if workflows.is_empty() {
        if !ctx.inventory.discovery_complete {
            let ev = ctx.record_inventory_evidence(
                rule_id,
                EvidenceDisposition::Insufficient,
                vec!["Incomplete inventory prevents workflow permission check.".to_string()],
                BTreeMap::new(),
            );
            return make_rule(
                rule_id,
                RuleOutcome::Unverified,
                Severity::High,
                "ACTIONS_PERMISSION_AMBIGUOUS",
                vec![ev],
                lim,
                vec!["Complete inventory required.".to_string()],
            );
        }
        let mut facts = BTreeMap::new();
        facts.insert("workflow_count".to_string(), FactValue::Int(0));
        let ev =
            ctx.record_inventory_evidence(rule_id, EvidenceDisposition::Accepted, vec![], facts);
        return make_rule(
            rule_id,
            RuleOutcome::NotApplicable,
            Severity::High,
            "NO_WORKFLOWS",
            vec![ev],
            lim,
            vec![],
        );
    }

    let mut refs = Vec::new();
    let mut compliant_contexts = 0usize;
    let mut write_contexts = 0usize;
    let mut ambiguous_contexts = 0usize;

    for wf in workflows {
        if !strict_workflow_yaml(wf) {
            ambiguous_contexts += 1;
            refs.push(record_bad_workflow(ctx, rule_id, wf));
            continue;
        }

        let root = wf.report.as_ref().unwrap().root.as_ref().unwrap();
        let Some(jobs) = workflow_jobs(root) else {
            ambiguous_contexts += 1;
            refs.push(record_unclassified_workflow(
                ctx, rule_id, wf, "jobs", root.line,
            ));
            continue;
        };
        let wf_perm = classify_permissions_node(root.node.get("permissions"));
        match wf_perm {
            PermClass::ReadOnly => compliant_contexts += 1,
            PermClass::Write => write_contexts += 1,
            PermClass::Ambiguous => ambiguous_contexts += 1,
            PermClass::Missing => {}
        }

        if let Some(perm_node) = root.node.get("permissions") {
            let mut facts = BTreeMap::new();
            facts.insert(
                "workflow_path".to_string(),
                FactValue::String(wf.entry.path.clone()),
            );
            facts.insert(
                "context_kind".to_string(),
                FactValue::String("workflow".to_string()),
            );
            facts.insert(
                "permission_class".to_string(),
                FactValue::String(wf_perm.as_str().to_string()),
            );
            let disp = match wf_perm {
                PermClass::ReadOnly | PermClass::Write => EvidenceDisposition::Accepted,
                PermClass::Missing | PermClass::Ambiguous => EvidenceDisposition::Insufficient,
            };
            refs.push(ctx.record_file_evidence(
                rule_id,
                &wf.entry,
                "scanner.parser_result",
                SourceLocator {
                    path: Some(wf.entry.path.clone()),
                    line_start: Some(perm_node.line),
                    line_end: Some(perm_node.line),
                    field: Some("permissions".to_string()),
                    stage: None,
                },
                wf.content_sha256.clone(),
                wf.byte_length,
                Some(ToolIdentity {
                    id: "aivogt-yaml-safe".to_string(),
                    version: SCANNER_VERSION.to_string(),
                }),
                ParserStatus::Success,
                disp,
                vec![],
                facts,
            ));
        }

        {
            for (job_id, job_node) in jobs {
                let job_perm = classify_permissions_node(job_node.node.get("permissions"));
                let effective = match job_perm {
                    PermClass::ReadOnly => {
                        compliant_contexts += 1;
                        PermClass::ReadOnly
                    }
                    PermClass::Write => {
                        write_contexts += 1;
                        PermClass::Write
                    }
                    PermClass::Ambiguous => {
                        ambiguous_contexts += 1;
                        PermClass::Ambiguous
                    }
                    PermClass::Missing => {
                        // Inherits workflow-level permissions unless reusable workflow call (`uses:`)
                        if job_node.node.get("uses").is_some() {
                            ambiguous_contexts += 1;
                            PermClass::Ambiguous
                        } else if wf_perm == PermClass::ReadOnly {
                            compliant_contexts += 1;
                            PermClass::ReadOnly
                        } else if wf_perm == PermClass::Write {
                            write_contexts += 1;
                            PermClass::Write
                        } else {
                            ambiguous_contexts += 1;
                            PermClass::Missing
                        }
                    }
                };

                let mut facts = BTreeMap::new();
                facts.insert(
                    "workflow_path".to_string(),
                    FactValue::String(wf.entry.path.clone()),
                );
                facts.insert(
                    "context_kind".to_string(),
                    FactValue::String("job".to_string()),
                );
                facts.insert("job_id".to_string(), FactValue::String(job_id.clone()));
                facts.insert(
                    "permission_class".to_string(),
                    FactValue::String(effective.as_str().to_string()),
                );
                let line = job_node
                    .node
                    .get("permissions")
                    .map(|p| p.line)
                    .unwrap_or(job_node.line);
                let disp = match effective {
                    PermClass::ReadOnly | PermClass::Write => EvidenceDisposition::Accepted,
                    PermClass::Missing | PermClass::Ambiguous => EvidenceDisposition::Insufficient,
                };
                refs.push(ctx.record_file_evidence(
                    rule_id,
                    &wf.entry,
                    "scanner.parser_result",
                    SourceLocator {
                        path: Some(wf.entry.path.clone()),
                        line_start: Some(line),
                        line_end: Some(line),
                        field: Some(format!("jobs.{job_id}.permissions")),
                        stage: None,
                    },
                    wf.content_sha256.clone(),
                    wf.byte_length,
                    Some(ToolIdentity {
                        id: "aivogt-yaml-safe".to_string(),
                        version: SCANNER_VERSION.to_string(),
                    }),
                    ParserStatus::Success,
                    disp,
                    vec![],
                    facts,
                ));
            }
        }
    }

    if write_contexts > 0 {
        accepted_failure_evidence(ctx, &mut refs, &mut lim);
        let rule = make_rule(
            rule_id,
            RuleOutcome::Fail,
            Severity::High,
            "ACTIONS_WRITE_PERMISSION_DECLARED",
            refs,
            lim,
            vec![],
        );
        ctx.push_finding(
            &rule,
            "Explicit write token permission declared in GitHub Actions workflow",
            "At least one workflow or job context declares write-all or an explicit write token permission.",
            "Restrict workflow/job permissions to read-only (e.g., permissions: { contents: read } or permissions: {}).",
        );
        rule
    } else if compliant_contexts > 0 && ambiguous_contexts == 0 && ctx.inventory.discovery_complete
    {
        make_rule(
            rule_id,
            RuleOutcome::Pass,
            Severity::High,
            "ACTIONS_PERMISSIONS_READ_ONLY",
            refs,
            lim,
            vec![],
        )
    } else if compliant_contexts > 0 && ambiguous_contexts > 0 {
        let rule = make_rule(
            rule_id,
            RuleOutcome::Partial,
            Severity::High,
            "ACTIONS_PERMISSION_AMBIGUOUS",
            refs,
            lim,
            vec!["Some workflow/job contexts declare read-only permissions while others omit permissions or use unresolved syntax.".to_string()],
        );
        ctx.push_finding(
            &rule,
            "Partial explicit read-only workflow permissions",
            "No explicit write permission was found, but one or more workflow/job contexts omit explicit permissions or use unresolved syntax.",
            "Declare explicit read-only permissions on every workflow and job.",
        );
        rule
    } else {
        if refs.is_empty() {
            refs.push(ctx.record_inventory_evidence(
                rule_id,
                EvidenceDisposition::Insufficient,
                vec!["Workflow permissions could not be verified.".to_string()],
                BTreeMap::new(),
            ));
        }
        make_rule(
            rule_id,
            RuleOutcome::Unverified,
            Severity::High,
            "ACTIONS_PERMISSION_AMBIGUOUS",
            refs,
            lim,
            vec!["Explicit permissions are missing, expression-based, or unparseable.".to_string()],
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PermClass {
    ReadOnly,
    Write,
    Missing,
    Ambiguous,
}

impl PermClass {
    fn as_str(self) -> &'static str {
        match self {
            PermClass::ReadOnly => "read_only",
            PermClass::Write => "write",
            PermClass::Missing => "missing",
            PermClass::Ambiguous => "ambiguous",
        }
    }
}

fn classify_permissions_node(node: Option<&LocatedNode>) -> PermClass {
    let Some(n) = node else {
        return PermClass::Missing;
    };
    match &n.node {
        YamlNode::Str(s) => match s.as_str() {
            "read-all" => PermClass::ReadOnly,
            "write-all" => PermClass::Write,
            _ => PermClass::Ambiguous,
        },
        YamlNode::Map(entries) => {
            let mut has_write = false;
            for (key, value) in entries {
                let permitted = match key.as_str() {
                    "actions" | "artifact-metadata" | "attestations" | "checks"
                    | "code-quality" | "contents" | "deployments" | "discussions" | "issues"
                    | "packages" | "pages" | "pull-requests" | "security-events" | "statuses" => {
                        &["read", "write", "none"][..]
                    }
                    "id-token" | "copilot-requests" => &["write", "none"][..],
                    "vulnerability-alerts" => &["read", "none"][..],
                    _ => return PermClass::Ambiguous,
                };
                let Some(value) = value.node.as_str() else {
                    return PermClass::Ambiguous;
                };
                if !permitted.contains(&value) {
                    return PermClass::Ambiguous;
                }
                has_write |= value == "write";
            }
            if has_write {
                PermClass::Write
            } else {
                PermClass::ReadOnly
            }
        }
        _ => PermClass::Ambiguous,
    }
}

/// AIVOGT-REPO-008: Third-party action immutable SHA pinning.
pub fn eval_repo_008(ctx: &mut EvalContext<'_>, workflows: &[ParsedWorkflow]) -> RuleResult {
    let rule_id = "AIVOGT-REPO-008";
    let mut lim = vec!["Literal full SHA or digest syntax is a static pinning signal; it does not verify the object, publisher, transitive dependencies or absence of vulnerabilities.".to_string()];

    if workflow_selection_ambiguous(ctx) {
        let ev = ctx.record_inventory_evidence(
            rule_id,
            EvidenceDisposition::Insufficient,
            vec![
                "Excluded or case-conflicting workflow candidates prevent complete selection."
                    .into(),
            ],
            BTreeMap::new(),
        );
        return make_rule(
            rule_id,
            RuleOutcome::Unverified,
            Severity::High,
            "ACTIONS_REFERENCE_UNCLASSIFIED",
            vec![ev],
            lim,
            vec!["Use readable regular tracked workflows without case aliases.".into()],
        );
    }
    if workflows.is_empty() {
        if !ctx.inventory.discovery_complete {
            let ev = ctx.record_inventory_evidence(
                rule_id,
                EvidenceDisposition::Insufficient,
                vec!["Incomplete inventory.".to_string()],
                BTreeMap::new(),
            );
            return make_rule(
                rule_id,
                RuleOutcome::Unverified,
                Severity::High,
                "ACTIONS_REFERENCE_UNCLASSIFIED",
                vec![ev],
                lim,
                vec!["Complete inventory required.".to_string()],
            );
        }
        let mut facts = BTreeMap::new();
        facts.insert("third_party_action_count".to_string(), FactValue::Int(0));
        let ev =
            ctx.record_inventory_evidence(rule_id, EvidenceDisposition::Accepted, vec![], facts);
        return make_rule(
            rule_id,
            RuleOutcome::NotApplicable,
            Severity::High,
            "NO_THIRD_PARTY_ACTIONS",
            vec![ev],
            lim,
            vec![],
        );
    }

    let mut refs = Vec::new();
    let mut pinned_count = 0usize;
    let mut mutable_count = 0usize;
    let mut unknown_count = 0usize;

    for wf in workflows {
        if !strict_workflow_yaml(wf) {
            unknown_count += 1;
            refs.push(record_bad_workflow(ctx, rule_id, wf));
            continue;
        }
        let root = wf.report.as_ref().unwrap().root.as_ref().unwrap();
        let Some(jobs) = workflow_jobs(root) else {
            unknown_count += 1;
            refs.push(record_unclassified_workflow(
                ctx, rule_id, wf, "jobs", root.line,
            ));
            continue;
        };
        for (job_id, job_node) in jobs {
            if job_node.node.get("uses").is_some() == job_node.node.get("steps").is_some() {
                unknown_count += 1;
                refs.push(record_unclassified_workflow(
                    ctx,
                    rule_id,
                    wf,
                    &format!("jobs.{job_id}"),
                    job_node.line,
                ));
                continue;
            }
            if let Some(uses_node) = job_node.node.get("uses") {
                if let Some(job_uses) = uses_node.node.as_str().map(|s| (uses_node.line, s)) {
                    classify_and_record_uses(
                        ctx,
                        rule_id,
                        wf,
                        job_id,
                        "uses",
                        job_uses.0,
                        job_uses.1,
                        &mut refs,
                        &mut pinned_count,
                        &mut mutable_count,
                        &mut unknown_count,
                    );
                } else {
                    unknown_count += 1;
                    refs.push(record_unclassified_workflow(
                        ctx,
                        rule_id,
                        wf,
                        &format!("jobs.{job_id}.uses"),
                        uses_node.line,
                    ));
                }
            }
            if let Some(steps_node) = job_node.node.get("steps") {
                let Some(steps) = steps_node.node.as_seq().filter(|steps| !steps.is_empty()) else {
                    unknown_count += 1;
                    refs.push(record_unclassified_workflow(
                        ctx,
                        rule_id,
                        wf,
                        &format!("jobs.{job_id}.steps"),
                        steps_node.line,
                    ));
                    continue;
                };
                for (step_idx, step_node) in steps.iter().enumerate() {
                    if step_node.node.as_map().is_none()
                        || step_node.node.get("uses").is_some()
                            == step_node.node.get("run").is_some()
                        || step_node
                            .node
                            .get("run")
                            .is_some_and(|run| run.node.as_str().is_none())
                    {
                        unknown_count += 1;
                        refs.push(record_unclassified_workflow(
                            ctx,
                            rule_id,
                            wf,
                            &format!("jobs.{job_id}.steps[{step_idx}]"),
                            step_node.line,
                        ));
                        continue;
                    }
                    if let Some(uses_node) = step_node.node.get("uses") {
                        if let Some(uses_str) = uses_node.node.as_str() {
                            classify_and_record_uses(
                                ctx,
                                rule_id,
                                wf,
                                job_id,
                                &format!("steps[{step_idx}].uses"),
                                uses_node.line,
                                uses_str,
                                &mut refs,
                                &mut pinned_count,
                                &mut mutable_count,
                                &mut unknown_count,
                            );
                        } else {
                            unknown_count += 1;
                            refs.push(record_unclassified_workflow(
                                ctx,
                                rule_id,
                                wf,
                                &format!("jobs.{job_id}.steps[{step_idx}].uses"),
                                uses_node.line,
                            ));
                        }
                    }
                }
            }
        }
    }

    if mutable_count > 0 {
        accepted_failure_evidence(ctx, &mut refs, &mut lim);
        let rule = make_rule(
            rule_id,
            RuleOutcome::Fail,
            Severity::High,
            "ACTIONS_MUTABLE_REF",
            refs,
            lim,
            vec![],
        );
        ctx.push_finding(
            &rule,
            "Third-party workflow actions use mutable refs instead of full commit SHAs",
            "One or more external GitHub Actions references use a mutable tag or branch instead of a 40-character commit SHA.",
            "Pin every third-party action reference to its full 40-character lowercase commit SHA (e.g., actions/checkout@<40-char-sha>).",
        );
        rule
    } else if pinned_count == 0 && unknown_count == 0 && ctx.inventory.discovery_complete {
        let mut facts = BTreeMap::new();
        facts.insert("third_party_action_count".to_string(), FactValue::Int(0));
        let ev =
            ctx.record_inventory_evidence(rule_id, EvidenceDisposition::Accepted, vec![], facts);
        make_rule(
            rule_id,
            RuleOutcome::NotApplicable,
            Severity::High,
            "NO_THIRD_PARTY_ACTIONS",
            vec![ev],
            lim,
            vec![],
        )
    } else if pinned_count > 0 && unknown_count == 0 && ctx.inventory.discovery_complete {
        make_rule(
            rule_id,
            RuleOutcome::Pass,
            Severity::High,
            "ACTIONS_PINNED",
            refs,
            lim,
            vec![],
        )
    } else if pinned_count > 0 && unknown_count > 0 {
        let rule = make_rule(
            rule_id,
            RuleOutcome::Partial,
            Severity::High,
            "ACTIONS_REFERENCE_UNCLASSIFIED",
            refs,
            lim,
            vec!["Recognized references are pinned, but one or more action references use unsupported or unparseable syntax.".to_string()],
        );
        ctx.push_finding(
            &rule,
            "Partial third-party action pinning verification",
            "Recognized external action references are SHA-pinned, while other references could not be statically classified.",
            "Replace expression-based or unclassifiable action references with explicit full commit SHAs.",
        );
        rule
    } else {
        if refs.is_empty() {
            refs.push(ctx.record_inventory_evidence(
                rule_id,
                EvidenceDisposition::Insufficient,
                vec!["Incomplete action reference inventory.".into()],
                BTreeMap::new(),
            ));
        }
        make_rule(
            rule_id,
            RuleOutcome::Unverified,
            Severity::High,
            "ACTIONS_REFERENCE_UNCLASSIFIED",
            refs,
            lim,
            vec![
                "Workflow parse or action reference tokenization could not be verified."
                    .to_string(),
            ],
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn classify_and_record_uses(
    ctx: &mut EvalContext<'_>,
    rule_id: &str,
    wf: &ParsedWorkflow,
    job_id: &str,
    field_path: &str,
    line: u64,
    uses_str: &str,
    refs: &mut Vec<String>,
    pinned_count: &mut usize,
    mutable_count: &mut usize,
    unknown_count: &mut usize,
) {
    let trimmed = uses_str.trim();
    let job_level = field_path == "uses";
    let valid_component = |part: &str| {
        !part.is_empty()
            && part != "."
            && part != ".."
            && part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    let parts_valid = |path: &str| path.split('/').all(valid_component);
    let valid_workflow = |path: &str| {
        path.strip_prefix(".github/workflows/").is_some_and(|file| {
            valid_component(file) && (file.ends_with(".yml") || file.ends_with(".yaml"))
        })
    };
    let is_hex = |s: &str, len: usize| s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit());
    let lower_hex =
        |s: &str, len: usize| is_hex(s, len) && !s.bytes().any(|b| b.is_ascii_uppercase());
    let valid_local = trimmed.strip_prefix("./").is_some_and(|path| {
        if job_level {
            valid_workflow(path)
        } else {
            parts_valid(path)
        }
    });
    if valid_local {
        return;
    }

    let (ref_kind, is_accepted) = if trimmed.contains("${{") {
        *unknown_count += 1;
        ("expression", false)
    } else if let Some(image) = trimmed.strip_prefix("docker://").filter(|_| !job_level) {
        let valid_image = |name: &str| {
            !name.is_empty()
                && name.split('/').all(|part| {
                    part.split(':').all(|piece| {
                        piece.starts_with(|c: char| c.is_ascii_alphanumeric())
                            && piece.ends_with(|c: char| c.is_ascii_alphanumeric())
                            && piece.bytes().all(|b| {
                                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')
                            })
                    }) && part.matches(':').count() <= 1
                })
        };
        match image.split_once("@sha256:") {
            Some((name, digest)) if valid_image(name) && lower_hex(digest, 64) => {
                *pinned_count += 1;
                ("docker_digest", true)
            }
            None if valid_image(image) => {
                *mutable_count += 1;
                ("docker_mutable", true)
            }
            _ => {
                *unknown_count += 1;
                ("unknown", false)
            }
        }
    } else if let Some((action, git_ref)) = trimmed.split_once('@') {
        let mut parts = action.splitn(3, '/');
        let valid_base =
            parts.next().is_some_and(valid_component) && parts.next().is_some_and(valid_component);
        let rest = parts.next();
        let valid_path = valid_base
            && if job_level {
                rest.is_some_and(valid_workflow)
            } else {
                rest.is_none_or(parts_valid)
            };
        let valid_ref = !git_ref.is_empty()
            && git_ref
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/'));
        if valid_path && lower_hex(git_ref, 40) {
            *pinned_count += 1;
            ("full_commit_sha", true)
        } else if valid_path && valid_ref && !is_hex(git_ref, 40) {
            *mutable_count += 1;
            ("mutable_tag_or_branch", true)
        } else {
            *unknown_count += 1;
            ("unknown", false)
        }
    } else {
        *unknown_count += 1;
        ("unknown", false)
    };

    let mut facts = BTreeMap::new();
    facts.insert(
        "workflow_path".to_string(),
        FactValue::String(wf.entry.path.clone()),
    );
    facts.insert("job_id".to_string(), FactValue::String(job_id.to_string()));
    facts.insert(
        "ref_kind".to_string(),
        FactValue::String(ref_kind.to_string()),
    );
    facts.insert(
        "pinned_sha".to_string(),
        FactValue::Bool(ref_kind == "full_commit_sha" || ref_kind == "docker_digest"),
    );

    refs.push(ctx.record_file_evidence(
        rule_id,
        &wf.entry,
        "scanner.parser_result",
        SourceLocator {
            path: Some(wf.entry.path.clone()),
            line_start: Some(line),
            line_end: Some(line),
            field: Some(format!("jobs.{job_id}.{field_path}")),
            stage: None,
        },
        wf.content_sha256.clone(),
        wf.byte_length,
        Some(ToolIdentity {
            id: "aivogt-yaml-safe".to_string(),
            version: SCANNER_VERSION.to_string(),
        }),
        ParserStatus::Success,
        if is_accepted {
            EvidenceDisposition::Accepted
        } else {
            EvidenceDisposition::Insufficient
        },
        vec![],
        facts,
    ));
}

/// AIVOGT-REPO-009: Checkout credential persistence setting.
pub fn eval_repo_009(ctx: &mut EvalContext<'_>, workflows: &[ParsedWorkflow]) -> RuleResult {
    let rule_id = "AIVOGT-REPO-009";
    let mut lim = vec!["Direct checkout input declarations only; do not prove actual action version, credential lifetime, token revocation or full secret protection. Omitted input is unverified (documented upstream default is enabled).".to_string()];

    if workflow_selection_ambiguous(ctx) {
        let ev = ctx.record_inventory_evidence(
            rule_id,
            EvidenceDisposition::Insufficient,
            vec![
                "Excluded or case-conflicting workflow candidates prevent complete selection."
                    .into(),
            ],
            BTreeMap::new(),
        );
        return make_rule(
            rule_id,
            RuleOutcome::Unverified,
            Severity::Medium,
            "CHECKOUT_CREDENTIALS_UNSPECIFIED",
            vec![ev],
            lim,
            vec!["Use readable regular tracked workflows without case aliases.".into()],
        );
    }
    if workflows.is_empty() {
        if !ctx.inventory.discovery_complete {
            let ev = ctx.record_inventory_evidence(
                rule_id,
                EvidenceDisposition::Insufficient,
                vec!["Incomplete inventory.".to_string()],
                BTreeMap::new(),
            );
            return make_rule(
                rule_id,
                RuleOutcome::Unverified,
                Severity::Medium,
                "CHECKOUT_CREDENTIALS_UNSPECIFIED",
                vec![ev],
                lim,
                vec!["Complete inventory required.".to_string()],
            );
        }
        let mut facts = BTreeMap::new();
        facts.insert("checkout_step_count".to_string(), FactValue::Int(0));
        let ev =
            ctx.record_inventory_evidence(rule_id, EvidenceDisposition::Accepted, vec![], facts);
        return make_rule(
            rule_id,
            RuleOutcome::NotApplicable,
            Severity::Medium,
            "NO_CHECKOUT_ACTION",
            vec![ev],
            lim,
            vec![],
        );
    }

    let mut refs = Vec::new();
    let mut disabled_count = 0usize;
    let mut enabled_count = 0usize;
    let mut unspecified_count = 0usize;
    let mut bad_wf = 0usize;

    for wf in workflows {
        if !strict_workflow_yaml(wf) {
            bad_wf += 1;
            refs.push(record_bad_workflow(ctx, rule_id, wf));
            continue;
        }
        let root = wf.report.as_ref().unwrap().root.as_ref().unwrap();
        let Some(jobs) = workflow_jobs(root) else {
            bad_wf += 1;
            refs.push(record_unclassified_workflow(
                ctx, rule_id, wf, "jobs", root.line,
            ));
            continue;
        };
        for (job_id, job_node) in jobs {
            let uses = job_node.node.get("uses");
            let steps = job_node.node.get("steps");
            if let (Some(call), None) = (uses, steps) {
                // Direct checkout scope does not traverse reusable workflows.
                if !call.node.as_str().is_some_and(valid_reusable_reference) {
                    bad_wf += 1;
                    refs.push(record_unclassified_workflow(
                        ctx,
                        rule_id,
                        wf,
                        &format!("jobs.{job_id}.uses"),
                        call.line,
                    ));
                }
                continue;
            }
            let Some(steps) = steps
                .filter(|_| uses.is_none())
                .and_then(|n| n.node.as_seq())
                .filter(|s| !s.is_empty())
            else {
                bad_wf += 1;
                refs.push(record_unclassified_workflow(
                    ctx,
                    rule_id,
                    wf,
                    &format!("jobs.{job_id}"),
                    job_node.line,
                ));
                continue;
            };
            for (step_idx, step_node) in steps.iter().enumerate() {
                let uses = step_node.node.get("uses");
                let run = step_node.node.get("run");
                if uses.is_none() && run.is_some_and(|n| n.node.as_str().is_some()) {
                    continue;
                }
                let class = uses
                    .filter(|_| run.is_none())
                    .and_then(|n| n.node.as_str())
                    .map(classify_checkout_reference);
                match class {
                    Some(CheckoutRef::Other) => continue,
                    Some(CheckoutRef::Checkout) => {}
                    _ => {
                        unspecified_count += 1;
                        refs.push(record_unclassified_workflow(
                            ctx,
                            rule_id,
                            wf,
                            &format!("jobs.{job_id}.steps[{step_idx}].uses"),
                            step_node.line,
                        ));
                        continue;
                    }
                }
                let persist_node = step_node
                    .node
                    .get("with")
                    .and_then(|w| w.node.get("persist-credentials"));
                let (state_str, disp) = match persist_node {
                    Some(n) => match n.node {
                        YamlNode::Bool(false) => {
                            disabled_count += 1;
                            ("false", EvidenceDisposition::Accepted)
                        }
                        YamlNode::Bool(true) => {
                            enabled_count += 1;
                            ("true", EvidenceDisposition::Accepted)
                        }
                        YamlNode::Str(ref s) if s.trim().eq_ignore_ascii_case("false") => {
                            disabled_count += 1;
                            ("false", EvidenceDisposition::Accepted)
                        }
                        YamlNode::Str(ref s) if s.trim().eq_ignore_ascii_case("true") => {
                            enabled_count += 1;
                            ("true", EvidenceDisposition::Accepted)
                        }
                        YamlNode::Str(ref s) if s.contains("${{") => {
                            unspecified_count += 1;
                            ("expression", EvidenceDisposition::Insufficient)
                        }
                        _ => {
                            unspecified_count += 1;
                            ("invalid", EvidenceDisposition::Insufficient)
                        }
                    },
                    None => {
                        unspecified_count += 1;
                        ("omitted", EvidenceDisposition::Insufficient)
                    }
                };

                let line = persist_node.map(|n| n.line).unwrap_or(step_node.line);
                let mut facts = BTreeMap::new();
                facts.insert(
                    "workflow_path".to_string(),
                    FactValue::String(wf.entry.path.clone()),
                );
                facts.insert("job_id".to_string(), FactValue::String(job_id.clone()));
                facts.insert("step_index".to_string(), FactValue::Int(step_idx as i64));
                facts.insert(
                    "persist_credentials_state".to_string(),
                    FactValue::String(state_str.to_string()),
                );

                refs.push(ctx.record_file_evidence(
                    rule_id,
                    &wf.entry,
                    "scanner.parser_result",
                    SourceLocator {
                        path: Some(wf.entry.path.clone()),
                        line_start: Some(line),
                        line_end: Some(line),
                        field: Some(format!(
                            "jobs.{job_id}.steps[{step_idx}].with.persist-credentials"
                        )),
                        stage: None,
                    },
                    wf.content_sha256.clone(),
                    wf.byte_length,
                    Some(ToolIdentity {
                        id: "aivogt-yaml-safe".to_string(),
                        version: SCANNER_VERSION.to_string(),
                    }),
                    ParserStatus::Success,
                    disp,
                    vec![],
                    facts,
                ));
            }
        }
    }

    if enabled_count > 0 {
        accepted_failure_evidence(ctx, &mut refs, &mut lim);
        let rule = make_rule(
            rule_id,
            RuleOutcome::Fail,
            Severity::Medium,
            "CHECKOUT_CREDENTIALS_ENABLED",
            refs,
            lim,
            vec![],
        );
        ctx.push_finding(
            &rule,
            "Checkout action explicitly persists credentials",
            "An actions/checkout step explicitly sets persist-credentials: true.",
            "Set with.persist-credentials: false on every actions/checkout step.",
        );
        rule
    } else if disabled_count == 0
        && unspecified_count == 0
        && bad_wf == 0
        && ctx.inventory.discovery_complete
    {
        let mut facts = BTreeMap::new();
        facts.insert("checkout_step_count".to_string(), FactValue::Int(0));
        let ev =
            ctx.record_inventory_evidence(rule_id, EvidenceDisposition::Accepted, vec![], facts);
        make_rule(
            rule_id,
            RuleOutcome::NotApplicable,
            Severity::Medium,
            "NO_CHECKOUT_ACTION",
            vec![ev],
            lim,
            vec![],
        )
    } else if disabled_count > 0
        && unspecified_count == 0
        && bad_wf == 0
        && ctx.inventory.discovery_complete
    {
        make_rule(
            rule_id,
            RuleOutcome::Pass,
            Severity::Medium,
            "CHECKOUT_CREDENTIALS_DISABLED",
            refs,
            lim,
            vec![],
        )
    } else if disabled_count > 0 {
        let rule = make_rule(
            rule_id,
            RuleOutcome::Partial,
            Severity::Medium,
            "CHECKOUT_CREDENTIALS_MIXED",
            refs,
            lim,
            vec!["Some checkout steps disable persist-credentials while others omit it or failed parsing.".to_string()],
        );
        ctx.push_finding(
            &rule,
            "Mixed checkout credential persistence configuration",
            "At least one actions/checkout step disables persist-credentials, while others omit it or use ambiguous syntax.",
            "Explicitly set persist-credentials: false on all actions/checkout steps.",
        );
        rule
    } else {
        if refs.is_empty() {
            refs.push(ctx.record_inventory_evidence(
                rule_id,
                EvidenceDisposition::Insufficient,
                vec!["Incomplete direct checkout inventory.".into()],
                BTreeMap::new(),
            ));
        }
        make_rule(
            rule_id,
            RuleOutcome::Unverified,
            Severity::Medium,
            "CHECKOUT_CREDENTIALS_UNSPECIFIED",
            refs,
            lim,
            vec!["Checkout steps omit persist-credentials, use expressions, or workflows failed safe parsing.".to_string()],
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CheckoutRef {
    Checkout,
    Other,
    Unknown,
}

fn valid_reference_component(part: &str) -> bool {
    !part.is_empty()
        && part != "."
        && part != ".."
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}
fn valid_git_action_ref(reference: &str) -> bool {
    !reference.is_empty()
        && reference.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        })
}
fn valid_reusable_reference(value: &str) -> bool {
    fn local(path: &str) -> bool {
        path.strip_prefix(".github/workflows/").is_some_and(|name| {
            valid_reference_component(name) && (name.ends_with(".yml") || name.ends_with(".yaml"))
        })
    }
    if let Some(path) = value.strip_prefix("./") {
        return local(path);
    }
    let Some((action, reference)) = value.split_once('@') else {
        return false;
    };
    let mut parts = action.splitn(3, '/');
    parts.next().is_some_and(valid_reference_component)
        && parts.next().is_some_and(valid_reference_component)
        && parts.next().is_some_and(local)
        && valid_git_action_ref(reference)
}
fn classify_checkout_reference(value: &str) -> CheckoutRef {
    if value.contains("${{") {
        return CheckoutRef::Unknown;
    }
    if value
        .strip_prefix("./")
        .is_some_and(|path| path.split('/').all(valid_reference_component))
    {
        return CheckoutRef::Other;
    }
    // A nonempty literal docker reference is outside direct checkout scope.
    if value.strip_prefix("docker://").is_some_and(|name| {
        !name.is_empty()
            && name.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-' | b':' | b'@')
            })
    }) {
        return CheckoutRef::Other;
    }
    let Some((action, reference)) = value.split_once('@') else {
        return CheckoutRef::Unknown;
    };
    let mut parts = action.split('/');
    if !parts.next().is_some_and(valid_reference_component)
        || !parts.next().is_some_and(valid_reference_component)
        || !parts.all(valid_reference_component)
        || !valid_git_action_ref(reference)
    {
        return CheckoutRef::Unknown;
    }
    if action.eq_ignore_ascii_case("actions/checkout") {
        CheckoutRef::Checkout
    } else {
        CheckoutRef::Other
    }
}

/// AIVOGT-REPO-010: Privileged workflow trigger review signal.
pub fn eval_repo_010(ctx: &mut EvalContext<'_>, workflows: &[ParsedWorkflow]) -> RuleResult {
    let rule_id = "AIVOGT-REPO-010";
    let mut lim = vec!["Static direct trigger/ref declaration signal only, not proof of checkout execution, provider guard behavior, exploitability or complete threat modeling.".to_string()];

    if workflow_selection_ambiguous(ctx) {
        let ev = ctx.record_inventory_evidence(
            rule_id,
            EvidenceDisposition::Insufficient,
            vec![
                "Excluded or case-conflicting workflow candidates prevent complete selection."
                    .into(),
            ],
            BTreeMap::new(),
        );
        return make_rule(
            rule_id,
            RuleOutcome::Unverified,
            Severity::High,
            "TRIGGER_PARSE_UNVERIFIED",
            vec![ev],
            lim,
            vec!["Use readable regular tracked workflows without case aliases.".into()],
        );
    }
    if workflows.is_empty() {
        if !ctx.inventory.discovery_complete {
            let ev = ctx.record_inventory_evidence(
                rule_id,
                EvidenceDisposition::Insufficient,
                vec!["Incomplete inventory.".to_string()],
                BTreeMap::new(),
            );
            return make_rule(
                rule_id,
                RuleOutcome::Unverified,
                Severity::High,
                "TRIGGER_PARSE_UNVERIFIED",
                vec![ev],
                lim,
                vec!["Complete inventory required.".to_string()],
            );
        }
        let mut facts = BTreeMap::new();
        facts.insert("workflow_count".to_string(), FactValue::Int(0));
        let ev =
            ctx.record_inventory_evidence(rule_id, EvidenceDisposition::Accepted, vec![], facts);
        return make_rule(
            rule_id,
            RuleOutcome::NotApplicable,
            Severity::High,
            "NO_WORKFLOWS",
            vec![ev],
            lim,
            vec![],
        );
    }

    let watched = ["pull_request_target", "workflow_run", "issue_comment"];
    let mut refs = Vec::new();
    let mut unsafe_confirmed_count = 0usize;
    let mut review_signal_count = 0usize;
    let mut clean_wf_count = 0usize;
    let mut bad_wf_count = 0usize;

    for wf in workflows {
        if !strict_workflow_yaml(wf) {
            bad_wf_count += 1;
            refs.push(record_bad_workflow(ctx, rule_id, wf));
            continue;
        }
        let root = wf.report.as_ref().unwrap().root.as_ref().unwrap();
        let Some(on_node) = root.node.get("on") else {
            bad_wf_count += 1;
            refs.push(record_unclassified_workflow(
                ctx, rule_id, wf, "on", root.line,
            ));
            continue;
        };
        let Some(triggers) = extract_triggers(on_node) else {
            bad_wf_count += 1;
            refs.push(record_unclassified_workflow(
                ctx,
                rule_id,
                wf,
                "on",
                on_node.line,
            ));
            continue;
        };
        if workflow_jobs(root).is_none() {
            bad_wf_count += 1;
            refs.push(record_unclassified_workflow(
                ctx, rule_id, wf, "jobs", root.line,
            ));
            continue;
        }
        let has_watched = triggers.iter().any(|t| watched.contains(&t.as_str()));
        let has_pr_target = triggers.iter().any(|t| t == "pull_request_target");
        let has_head_checkout = has_pr_target && workflow_checks_out_pr_head(root);

        if has_head_checkout {
            unsafe_confirmed_count += 1;
            let mut facts = BTreeMap::new();
            facts.insert(
                "workflow_path".to_string(),
                FactValue::String(wf.entry.path.clone()),
            );
            facts.insert(
                "combination_status".to_string(),
                FactValue::String("unsafe_confirmed".to_string()),
            );
            facts.insert(
                "trigger".to_string(),
                FactValue::String("pull_request_target".to_string()),
            );
            facts.insert("checkout_pr_head".to_string(), FactValue::Bool(true));
            refs.push(ctx.record_file_evidence(
                rule_id,
                &wf.entry,
                "scanner.parser_result",
                SourceLocator {
                    path: Some(wf.entry.path.clone()),
                    line_start: Some(on_node.line),
                    line_end: Some(on_node.line),
                    field: Some("on".to_string()),
                    stage: None,
                },
                wf.content_sha256.clone(),
                wf.byte_length,
                Some(ToolIdentity {
                    id: "aivogt-yaml-safe".to_string(),
                    version: SCANNER_VERSION.to_string(),
                }),
                ParserStatus::Success,
                EvidenceDisposition::Accepted,
                vec![],
                facts,
            ));
        } else if has_watched {
            review_signal_count += 1;
            let watched_found: Vec<String> = triggers
                .iter()
                .filter(|t| watched.contains(&t.as_str()))
                .cloned()
                .collect();
            let mut facts = BTreeMap::new();
            facts.insert(
                "workflow_path".to_string(),
                FactValue::String(wf.entry.path.clone()),
            );
            facts.insert(
                "combination_status".to_string(),
                FactValue::String("review_required".to_string()),
            );
            facts.insert(
                "watched_triggers".to_string(),
                FactValue::String(watched_found.join(",")),
            );
            refs.push(ctx.record_file_evidence(
                rule_id,
                &wf.entry,
                "scanner.parser_result",
                SourceLocator {
                    path: Some(wf.entry.path.clone()),
                    line_start: Some(on_node.line),
                    line_end: Some(on_node.line),
                    field: Some("on".to_string()),
                    stage: None,
                },
                wf.content_sha256.clone(),
                wf.byte_length,
                Some(ToolIdentity {
                    id: "aivogt-yaml-safe".to_string(),
                    version: SCANNER_VERSION.to_string(),
                }),
                ParserStatus::Success,
                EvidenceDisposition::Accepted,
                vec![],
                facts,
            ));
        } else {
            clean_wf_count += 1;
            let mut facts = BTreeMap::new();
            facts.insert(
                "workflow_path".to_string(),
                FactValue::String(wf.entry.path.clone()),
            );
            facts.insert(
                "combination_status".to_string(),
                FactValue::String("no_watched_trigger".to_string()),
            );
            refs.push(ctx.record_file_evidence(
                rule_id,
                &wf.entry,
                "scanner.parser_result",
                SourceLocator {
                    path: Some(wf.entry.path.clone()),
                    line_start: Some(on_node.line),
                    line_end: Some(on_node.line),
                    field: Some("on".to_string()),
                    stage: None,
                },
                wf.content_sha256.clone(),
                wf.byte_length,
                Some(ToolIdentity {
                    id: "aivogt-yaml-safe".to_string(),
                    version: SCANNER_VERSION.to_string(),
                }),
                ParserStatus::Success,
                EvidenceDisposition::Accepted,
                vec![],
                facts,
            ));
        }
    }

    if unsafe_confirmed_count > 0 {
        accepted_failure_evidence(ctx, &mut refs, &mut lim);
        let rule = make_rule(
            rule_id,
            RuleOutcome::Fail,
            Severity::High,
            "UNSAFE_CONTEXT_COMBINATION_CONFIRMED",
            refs,
            lim,
            vec![],
        );
        ctx.push_finding(
            &rule,
            "Unsafe pull_request_target + PR head checkout combination detected",
            "A workflow declares pull_request_target and a direct checkout targeting the pull-request head; execution and risk require review.",
            "Avoid checking out PR head refs inside pull_request_target workflows; separate unprivileged build/test from privileged actions.",
        );
        rule
    } else if review_signal_count > 0 {
        let rule = make_rule(
            rule_id,
            RuleOutcome::Partial,
            Severity::High,
            "PRIVILEGED_TRIGGER_REVIEW_REQUIRED",
            refs,
            lim,
            vec!["A watched privileged trigger is present without confirmed PR-head checkout; human security review required.".to_string()],
        );
        ctx.push_finding(
            &rule,
            "Privileged workflow trigger requires manual security review",
            "A workflow uses pull_request_target, workflow_run, or issue_comment; static signals did not confirm PR-head checkout, but human review is required.",
            "Review untrusted payload handling, token permissions, and ref checkouts in privileged-trigger workflows.",
        );
        rule
    } else if clean_wf_count > 0 && bad_wf_count == 0 && ctx.inventory.discovery_complete {
        make_rule(
            rule_id,
            RuleOutcome::Pass,
            Severity::High,
            "NO_PRIVILEGED_TRIGGER_SIGNAL",
            refs,
            lim,
            vec![],
        )
    } else {
        make_rule(
            rule_id,
            RuleOutcome::Unverified,
            Severity::High,
            "TRIGGER_PARSE_UNVERIFIED",
            refs,
            lim,
            vec![
                "One or more workflows could not be classified in the supported trigger profile."
                    .to_string(),
            ],
        )
    }
}

fn extract_triggers(on_node: &LocatedNode) -> Option<Vec<String>> {
    // Explicit event names from GitHub workflow events documentation. Unknown
    // extensions, expressions and malformed values cannot prove absence.
    let known = |name: &str| {
        matches!(
            name,
            "branch_protection_rule"
                | "check_run"
                | "check_suite"
                | "create"
                | "delete"
                | "deployment"
                | "deployment_status"
                | "discussion"
                | "discussion_comment"
                | "fork"
                | "gollum"
                | "issue_comment"
                | "issues"
                | "label"
                | "merge_group"
                | "milestone"
                | "page_build"
                | "public"
                | "pull_request"
                | "pull_request_review"
                | "pull_request_review_comment"
                | "pull_request_target"
                | "push"
                | "registry_package"
                | "release"
                | "repository_dispatch"
                | "schedule"
                | "status"
                | "watch"
                | "workflow_call"
                | "workflow_dispatch"
                | "workflow_run"
        )
    };
    let triggers: Vec<String> = match &on_node.node {
        YamlNode::Str(s) => vec![s.clone()],
        YamlNode::Seq(items) => items
            .iter()
            .map(|i| i.node.as_str().map(str::to_string))
            .collect::<Option<_>>()?,
        YamlNode::Map(entries) => {
            if entries.iter().any(|(key, value)| {
                if key == "schedule" {
                    !value.node.as_seq().is_some_and(|s| !s.is_empty())
                } else {
                    !matches!(value.node, YamlNode::Null | YamlNode::Map(_))
                }
            }) {
                return None;
            }
            entries.iter().map(|(k, _)| k.clone()).collect()
        }
        _ => return None,
    };
    (!triggers.is_empty() && triggers.iter().all(|s| known(s))).then_some(triggers)
}

fn workflow_checks_out_pr_head(root: &LocatedNode) -> bool {
    let Some(jobs) = workflow_jobs(root) else {
        return false;
    };
    for (_job_id, job_node) in jobs {
        if job_node.node.get("uses").is_some() {
            continue;
        }
        let Some(steps) = job_node.node.get("steps").and_then(|s| s.node.as_seq()) else {
            continue;
        };
        for step_node in steps {
            if step_node.node.get("run").is_some() {
                continue;
            }
            let Some(uses_str) = step_node.node.get("uses").and_then(|u| u.node.as_str()) else {
                continue;
            };
            if classify_checkout_reference(uses_str) != CheckoutRef::Checkout {
                continue;
            }
            let Some(reference) = step_node
                .node
                .get("with")
                .and_then(|w| w.node.get("ref"))
                .and_then(|r| r.node.as_str())
            else {
                continue;
            };
            if reference
                .trim()
                .strip_prefix("${{")
                .and_then(|s| s.strip_suffix("}}"))
                .is_some_and(|s| {
                    matches!(
                        s.trim(),
                        "github.event.pull_request.head.sha" | "github.event.pull_request.head.ref"
                    )
                })
            {
                return true;
            }
        }
    }
    false
}
