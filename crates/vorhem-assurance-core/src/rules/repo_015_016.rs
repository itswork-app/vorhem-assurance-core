use super::{make_rule, EvalContext};
use crate::collector::BlobReadOutcome;
use crate::model::{
    EvidenceDisposition, FactValue, ParserStatus, RuleOutcome, RuleResult, Severity, SourceLocator,
    ToolIdentity, SCANNER_VERSION,
};
use crate::parsers::{docker_hygiene, iac};
use std::collections::{BTreeMap, HashSet};

fn is_dockerfile_path(path: &str) -> bool {
    let fname = path.rsplit('/').next().unwrap_or(path);
    fname == "Dockerfile" || fname.starts_with("Dockerfile.") || fname.ends_with(".Dockerfile")
}

#[derive(Clone, Copy)]
enum Profile {
    Docker,
    Iac,
}

impl Profile {
    fn candidate(self, path: &str) -> bool {
        match self {
            Self::Docker => is_dockerfile_path(path),
            Self::Iac => iac::manifest_format(path).is_some(),
        }
    }
    fn folded_candidate(self, path: &str) -> bool {
        let lower = path.to_ascii_lowercase();
        match self {
            Self::Docker => {
                let fname = lower.rsplit('/').next().unwrap_or(&lower);
                fname == "dockerfile"
                    || fname.starts_with("dockerfile.")
                    || fname.ends_with(".dockerfile")
            }
            Self::Iac => iac::manifest_format(&lower).is_some(),
        }
    }
    fn rule(self) -> &'static str {
        match self {
            Self::Docker => "VORHEM-REPO-015",
            Self::Iac => "VORHEM-REPO-016",
        }
    }
    fn parser(self) -> &'static str {
        match self {
            Self::Docker => "vorhem-dockerfile-parser",
            Self::Iac => "vorhem-iac-parser",
        }
    }
    fn reason(self, outcome: RuleOutcome) -> &'static str {
        match (self, outcome) {
            (Self::Docker, RuleOutcome::Pass) => "DOCKERFILE_HARDENED",
            (Self::Docker, RuleOutcome::Fail) => "DOCKERFILE_SECURITY_VIOLATION",
            (Self::Docker, RuleOutcome::NotApplicable) => "NO_DOCKERFILE_PRESENT",
            (Self::Docker, _) => "DOCKERFILE_HARDENING_UNRESOLVED",
            (Self::Iac, RuleOutcome::Pass) => "IAC_CONFIG_SAFE",
            (Self::Iac, RuleOutcome::Fail) => "IAC_MISCONFIGURATION_DETECTED",
            (Self::Iac, RuleOutcome::NotApplicable) => "NO_IAC_MANIFESTS_PRESENT",
            (Self::Iac, _) => "IAC_CONFIG_UNRESOLVED",
        }
    }
    fn limitations(self) -> Vec<String> {
        vec![match self {
            Self::Docker=>"Bounded direct Dockerfile declarations: literal non-latest tags satisfy the avoid-latest policy but remain mutable; no registry, signature, SBOM, effective account, full shell or runtime image verification.",
            Self::Iac=>"Bounded explicit Compose/Kubernetes privilege and AWS Terraform IPv4 ingress declarations only; omitted fields do not attest effective defaults, provider schema, merged deployment, runtime IAM or admission policies. Other formats and dynamic expressions are unresolved.",
        }.into()]
    }
    fn facts(
        self,
        bytes: &[u8],
        path: &str,
        limits: &crate::model::ResourceLimits,
    ) -> (BTreeMap<String, FactValue>, bool, bool) {
        let mut facts = BTreeMap::new();
        facts.insert("path".into(), FactValue::String(path.into()));
        let Ok(content) = std::str::from_utf8(bytes) else {
            return (facts, false, true);
        };
        let (values, fail, unknown) = match self {
            Self::Docker => {
                let r = docker_hygiene::inspect(content, limits);
                (
                    vec![
                        ("uses_latest_tag", r.latest),
                        ("piped_remote_shell", r.piped_shell),
                        ("missing_non_root_user", r.missing_non_root),
                    ],
                    r.violated(),
                    r.uncertain,
                )
            }
            Self::Iac => {
                let r = iac::inspect(
                    content,
                    iac::manifest_format(path).expect("candidate format"),
                    limits,
                );
                (
                    vec![
                        ("privileged_container", r.privileged),
                        ("allow_privilege_escalation", r.escalation),
                        ("root_run_as_user", r.root),
                        ("open_cidr_block", r.open_cidr),
                    ],
                    r.violated(),
                    r.uncertain,
                )
            }
        };
        for (key, value) in values {
            facts.insert(
                key.into(),
                if unknown && !value {
                    FactValue::Null
                } else {
                    FactValue::Bool(value)
                },
            );
        }
        (facts, fail, unknown)
    }
}

fn evaluate(ctx: &mut EvalContext<'_>, profile: Profile) -> RuleResult {
    let rule_id = profile.rule();
    let mut limitations = profile.limitations();
    let ambiguous = ctx.inventory.excluded_paths.iter().any(|x| {
        x.split_once(':')
            .is_some_and(|(_, p)| profile.folded_candidate(p))
    }) || ctx
        .inventory
        .case_collisions
        .iter()
        .any(|p| profile.folded_candidate(p))
        || ctx
            .inventory
            .ordered_paths
            .iter()
            .any(|p| profile.folded_candidate(p) && !profile.candidate(p));
    if !ctx.inventory.discovery_complete || ambiguous {
        let ev = ctx.record_inventory_evidence(
            rule_id,
            EvidenceDisposition::Insufficient,
            vec!["Incomplete, excluded or case-ambiguous candidate inventory.".into()],
            BTreeMap::new(),
        );
        return make_rule(
            rule_id,
            RuleOutcome::Unverified,
            Severity::High,
            profile.reason(RuleOutcome::Unverified),
            vec![ev],
            limitations,
            vec!["Complete regular canonical candidate inventory required.".into()],
        );
    }
    let candidates: Vec<_> = ctx
        .inventory
        .ordered_paths
        .iter()
        .filter(|p| profile.candidate(p))
        .filter_map(|p| ctx.inventory.entries_by_path.get(p).cloned())
        .collect();
    if candidates.is_empty() {
        let key = match profile {
            Profile::Docker => "dockerfile_count",
            Profile::Iac => "iac_manifest_count",
        };
        let ev = ctx.record_inventory_evidence(
            rule_id,
            EvidenceDisposition::Accepted,
            vec![],
            BTreeMap::from([(key.into(), FactValue::Int(0))]),
        );
        return make_rule(
            rule_id,
            RuleOutcome::NotApplicable,
            Severity::High,
            profile.reason(RuleOutcome::NotApplicable),
            vec![ev],
            limitations,
            vec![],
        );
    }
    let mut refs = Vec::new();
    let mut failed = false;
    let mut unresolved = false;
    for entry in &candidates {
        let (hash, length, facts, fail, unknown, status) = match ctx.read_blob(entry) {
            BlobReadOutcome::Ok {
                bytes,
                content_sha256,
                byte_length,
                ..
            } => {
                ctx.mark_parsed(entry);
                let (facts, fail, unknown) = profile.facts(&bytes, &entry.path, ctx.limits);
                let status = if unknown {
                    if fail {
                        ParserStatus::Partial
                    } else {
                        ParserStatus::Unsupported
                    }
                } else {
                    ParserStatus::Success
                };
                (
                    Some(content_sha256),
                    Some(byte_length),
                    facts,
                    fail,
                    unknown,
                    status,
                )
            }
            BlobReadOutcome::LfsPointer { .. }
            | BlobReadOutcome::LimitExceeded { .. }
            | BlobReadOutcome::Error { .. } => (
                None,
                entry.byte_length,
                BTreeMap::from([("path".into(), FactValue::String(entry.path.clone()))]),
                false,
                true,
                ParserStatus::Failed,
            ),
        };
        failed |= fail;
        unresolved |= unknown;
        let disposition = if unknown && !fail {
            EvidenceDisposition::Insufficient
        } else {
            EvidenceDisposition::Accepted
        };
        let lim = if unknown {
            vec!["Unsupported, malformed, unreadable or resource-limited declaration; only positively established signals are asserted.".into()]
        } else {
            vec![]
        };
        refs.push(ctx.record_file_evidence(
            rule_id,
            entry,
            "scanner.parser_result",
            SourceLocator {
                path: Some(entry.path.clone()),
                line_start: hash.as_ref().map(|_| 1),
                line_end: None,
                field: None,
                stage: None,
            },
            hash,
            length,
            Some(ToolIdentity {
                id: profile.parser().into(),
                version: SCANNER_VERSION.into(),
            }),
            status,
            disposition,
            lim,
            facts,
        ));
    }
    let outcome = if failed {
        RuleOutcome::Fail
    } else if unresolved {
        RuleOutcome::Unverified
    } else {
        RuleOutcome::Pass
    };
    if failed {
        let accepted: HashSet<_> = ctx
            .evidence
            .iter()
            .filter(|ev| ev.disposition == EvidenceDisposition::Accepted)
            .map(|ev| ev.evidence_id.as_str())
            .collect();
        refs.retain(|id| accepted.contains(id.as_str()));
        if unresolved {
            limitations.push("Incomplete evidence remains in the report; FAIL cites accepted evidence of positively established declarations only.".into());
        }
    }
    let conditions = if unresolved {
        vec![
            "One or more declarations could not be fully resolved within the bounded profile."
                .into(),
        ]
    } else {
        vec![]
    };
    let rule = make_rule(
        rule_id,
        outcome,
        Severity::High,
        profile.reason(outcome),
        refs,
        limitations,
        conditions,
    );
    if failed {
        match profile{
            Profile::Docker=>ctx.push_finding(&rule,"Container image hardening declaration violation","A supported Dockerfile declaration uses explicit or implicit latest, a direct fetch-to-shell build pipeline, or lacks a final-stage literal non-root USER.","Use explicit non-latest or immutable digest references, avoid direct fetch-to-shell builds, and declare a final-stage non-root user."),
            Profile::Iac=>ctx.push_finding(&rule,"Unsafe privilege or open IPv4 ingress declaration","A supported deployment declaration enables privileged execution, explicit privilege escalation, UID zero, or 0.0.0.0/0 ingress.","Disable explicit privileged/escalation flags, use a non-root UID, and constrain supported ingress CIDR declarations."),
        }
    }
    rule
}

pub fn eval_repo_015(ctx: &mut EvalContext<'_>) -> RuleResult {
    evaluate(ctx, Profile::Docker)
}
pub fn eval_repo_016(ctx: &mut EvalContext<'_>) -> RuleResult {
    evaluate(ctx, Profile::Iac)
}
