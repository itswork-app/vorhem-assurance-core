use serde_json::json;
use std::collections::BTreeMap;
use vorhem_assurance_core::canonical::{compute_manifest_digest, to_jcs_bytes};
use vorhem_assurance_core::error::ErrorCode;
use vorhem_assurance_core::json_strict::parse_strict_json;
use vorhem_assurance_core::model::{
    AssessmentMetadata, AssessmentStatus, AssuranceReport, Coverage, DiscoveryStatus,
    EvidenceDisposition, EvidenceRecord, FactValue, Finding, FindingOutcome, ParserStatus,
    RuleOutcome, RuleResult, Scope, Severity, SourceLocator, Subject, ToolIdentity,
    MANIFEST_DIGEST_ALGORITHM, PROFILE_ID, PROFILE_VERSION, REPORT_SCHEMA_VERSION,
    RULE_PACK_VERSION, SCANNER_VERSION,
};
use vorhem_assurance_core::validate_report_str;

fn sample_subject(commit_sha: &str) -> Subject {
    Subject {
        provider: "github".to_string(),
        repository: "example-org/reference".to_string(),
        repository_id: Some("123456789".to_string()),
        commit_sha: commit_sha.to_string(),
    }
}

fn sample_report() -> AssuranceReport {
    let commit_sha = "1111111111111111111111111111111111111111";
    let assessment_id = "assess-20261212-0001".to_string();
    let subject = sample_subject(commit_sha);

    let mut facts1 = BTreeMap::new();
    facts1.insert(
        "path".to_string(),
        FactValue::String("SECURITY.md".to_string()),
    );
    facts1.insert("readable".to_string(), FactValue::Bool(true));

    let mut facts2 = BTreeMap::new();
    facts2.insert("lockfile_missing".to_string(), FactValue::Bool(true));
    facts2.insert("missing_count".to_string(), FactValue::Int(1));

    let ev1 = EvidenceRecord {
        evidence_id: "ev-repo-002-0001".to_string(),
        assessment_id: assessment_id.clone(),
        subject: subject.clone(),
        source_type: "github.blob_metadata".to_string(),
        source_locator: SourceLocator {
            path: Some("SECURITY.md".to_string()),
            line_start: Some(1),
            line_end: Some(20),
            field: None,
            stage: None,
        },
        blob_sha: Some("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()),
        content_sha256: Some(
            "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string(),
        ),
        byte_length: Some(512),
        rule_id: "VORHEM-REPO-002".to_string(),
        rule_version: "0.1.1".to_string(),
        profile_version: PROFILE_VERSION.to_string(),
        collector: ToolIdentity {
            id: "vorhem-git-collector".to_string(),
            version: "0.1.0".to_string(),
        },
        parser: Some(ToolIdentity {
            id: "vorhem-utf8-reader".to_string(),
            version: "0.1.0".to_string(),
        }),
        collected_at: "2026-12-12T12:00:00Z".to_string(),
        parser_status: ParserStatus::Success,
        discovery_status: DiscoveryStatus::Complete,
        disposition: EvidenceDisposition::Accepted,
        limitations: vec![],
        facts: facts1,
    };

    let ev2 = EvidenceRecord {
        evidence_id: "ev-repo-004-0001".to_string(),
        assessment_id: assessment_id.clone(),
        subject: subject.clone(),
        source_type: "github.commit_tree_inventory".to_string(),
        source_locator: SourceLocator {
            path: Some("Cargo.toml".to_string()),
            line_start: None,
            line_end: None,
            field: None,
            stage: None,
        },
        blob_sha: Some("cccccccccccccccccccccccccccccccccccccccc".to_string()),
        content_sha256: Some(
            "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd".to_string(),
        ),
        byte_length: Some(256),
        rule_id: "VORHEM-REPO-004".to_string(),
        rule_version: "0.1.5".to_string(),
        profile_version: PROFILE_VERSION.to_string(),
        collector: ToolIdentity {
            id: "vorhem-git-collector".to_string(),
            version: "0.1.0".to_string(),
        },
        parser: None,
        collected_at: "2026-12-12T12:00:00Z".to_string(),
        parser_status: ParserStatus::NotRequired,
        discovery_status: DiscoveryStatus::Complete,
        disposition: EvidenceDisposition::Accepted,
        limitations: vec![],
        facts: facts2,
    };

    let mut report = AssuranceReport {
        schema_version: REPORT_SCHEMA_VERSION.to_string(),
        assessment: AssessmentMetadata {
            assessment_id,
            status: AssessmentStatus::Completed,
            created_at: "2026-12-12T12:00:00Z".to_string(),
            scanner_version: SCANNER_VERSION.to_string(),
            profile_version: PROFILE_VERSION.to_string(),
            rule_pack_version: RULE_PACK_VERSION.to_string(),
            manifest_digest: "0".repeat(64),
            manifest_digest_algorithm: MANIFEST_DIGEST_ALGORITHM.to_string(),
        },
        subject,
        scope: Scope {
            profile_id: PROFILE_ID.to_string(),
            included_paths: vec!["**/*".to_string()],
            excluded_paths: vec![".git/**".to_string()],
            supported_formats: vec![
                "yaml".to_string(),
                "toml".to_string(),
                "markdown".to_string(),
            ],
        },
        coverage: Coverage {
            discovery_complete: true,
            pagination_complete: true,
            files_discovered: 10,
            files_retrieved: 2,
            files_parsed: 1,
            files_skipped: 0,
            errors: vec![],
        },
        rules: vec![
            RuleResult {
                rule_id: "VORHEM-REPO-002".to_string(),
                rule_version: "0.1.1".to_string(),
                outcome: RuleOutcome::Pass,
                severity: Severity::Low,
                reason_code: "SECURITY_POLICY_PRESENT".to_string(),
                evidence_refs: vec!["ev-repo-002-0001".to_string()],
                limitations: vec![
                    "Presence does not prove incident response effectiveness.".to_string()
                ],
                unresolved_conditions: vec![],
            },
            RuleResult {
                rule_id: "VORHEM-REPO-004".to_string(),
                rule_version: "0.1.5".to_string(),
                outcome: RuleOutcome::Fail,
                severity: Severity::Medium,
                reason_code: "LOCKFILE_MISSING".to_string(),
                evidence_refs: vec!["ev-repo-004-0001".to_string()],
                limitations: vec![],
                unresolved_conditions: vec![],
            },
        ],
        evidence: vec![ev1, ev2],
        findings: vec![Finding {
            finding_id: "find-repo-004-0001".to_string(),
            rule_id: "VORHEM-REPO-004".to_string(),
            rule_version: "0.1.5".to_string(),
            outcome: FindingOutcome::Fail,
            title: "Missing Cargo.lock for Rust manifest".to_string(),
            severity: Severity::Medium,
            summary: "Cargo.toml was discovered without a tracked Cargo.lock.".to_string(),
            remediation: "Generate and commit Cargo.lock for reproducible builds.".to_string(),
            evidence_refs: vec!["ev-repo-004-0001".to_string()],
        }],
    };

    // The complete-profile wire contract requires all fourteen registered rule
    // identities. This hand-built fixture tests structure, not actual verdict truth.
    for n in (1..=12).chain([15, 16]).filter(|n| *n != 2 && *n != 4) {
        let rule_id = format!("VORHEM-REPO-{n:03}");
        let evidence_id = format!("ev-synthetic-{n:03}");
        let mut ev = report.evidence[1].clone();
        ev.evidence_id = evidence_id.clone();
        ev.rule_id = rule_id.clone();
        ev.rule_version = if n == 6 {
            "0.1.4"
        } else if n == 15 {
            "0.1.3"
        } else if matches!(n, 7 | 8 | 11) {
            "0.1.2"
        } else if matches!(n, 3 | 5 | 9 | 10 | 12 | 16) {
            "0.1.1"
        } else {
            "0.1.0"
        }
        .into();
        ev.source_type = "github.commit_tree_inventory".into();
        ev.source_locator.path = None;
        ev.blob_sha = None;
        ev.content_sha256 = None;
        ev.byte_length = None;
        ev.facts.clear();
        if n == 1 {
            ev.facts
                .insert("subject_bound".into(), FactValue::Bool(true));
            ev.facts.insert(
                "provider".into(),
                FactValue::String(report.subject.provider.clone()),
            );
            ev.facts.insert(
                "canonical_name".into(),
                FactValue::String(report.subject.repository.clone()),
            );
            ev.facts.insert(
                "resolved_commit_sha".into(),
                FactValue::String(report.subject.commit_sha.clone()),
            );
        }
        report.evidence.push(ev);
        report.rules.push(RuleResult {
            rule_id,
            rule_version: if n == 6 {
                "0.1.4"
            } else if n == 15 {
                "0.1.3"
            } else if matches!(n, 7 | 8 | 11) {
                "0.1.2"
            } else if matches!(n, 3 | 5 | 9 | 10 | 12 | 16) {
                "0.1.1"
            } else {
                "0.1.0"
            }
            .into(),
            outcome: if n == 1 {
                RuleOutcome::Pass
            } else {
                RuleOutcome::NotApplicable
            },
            severity: Severity::Info,
            reason_code: "SYNTHETIC_FIXTURE".into(),
            evidence_refs: vec![evidence_id],
            limitations: vec![],
            unresolved_conditions: vec![],
        });
    }
    report.assessment.manifest_digest = compute_manifest_digest(&report).expect("digest");
    report
}

#[test]
fn test_01_golden_report_passes_full_validation() {
    let report = sample_report();
    let json_str = serde_json::to_string_pretty(&report).unwrap();
    let validated = validate_report_str(&json_str).expect("golden report must pass");
    assert_eq!(validated, report);
}

#[test]
fn test_02_manifest_digest_determinism_and_sensitivity() {
    let r1 = sample_report();
    let mut r2 = sample_report();
    r2.assessment.created_at = "2026-12-13T09:30:00Z".to_string();
    r2.assessment.assessment_id = "assess-different-run-9999".to_string();
    r2.evidence[0].collected_at = "2026-12-13T09:30:01Z".to_string();

    assert_eq!(
        compute_manifest_digest(&r1).unwrap(),
        compute_manifest_digest(&r2).unwrap(),
        "timestamps and run-local assessment_id must not change deterministic digest"
    );

    let mut r3 = sample_report();
    r3.rules[0].outcome = RuleOutcome::Unverified;
    assert_ne!(
        compute_manifest_digest(&r1).unwrap(),
        compute_manifest_digest(&r3).unwrap(),
        "outcome change must alter manifest_digest"
    );
}

#[test]
fn test_03_jcs_rfc8785_utf16_sorting_and_escaping() {
    // Non-BMP U+1F600 encodes in UTF-16 as surrogate pair starting 0xD83D,
    // which sorts BEFORE U+FF01 (0xFF01) in UTF-16 even though U+1F600 > U+FF01 in UTF-8/scalar order.
    let val = json!({
        "\u{FF01}": 1,
        "\u{1F600}": 2,
        "b": "line1\nline2\t\"q\"\\",
        "a": "\u{0001}"
    });
    let bytes = to_jcs_bytes(&val).unwrap();
    let s = String::from_utf8(bytes).unwrap();
    assert_eq!(
        s,
        r#"{"a":"\u0001","b":"line1\nline2\t\"q\"\\","😀":2,"！":1}"#
    );
}

#[test]
fn test_04_duplicate_json_key_rejected() {
    let raw = r#"{"schema_version":"0.1.0","schema_version":"0.1.0"}"#;
    let err = validate_report_str(raw).unwrap_err();
    assert_eq!(err[0].code, ErrorCode::ParseError);
    assert!(err[0].message.contains("duplicate object key"));
}

#[test]
fn test_05_floating_point_number_rejected() {
    let raw = r#"{"score": 1.5}"#;
    let err = parse_strict_json(raw, 32).unwrap_err();
    let diag: vorhem_assurance_core::error::ValidationDiagnostic = err.into();
    assert_eq!(diag.code, ErrorCode::ParseError);
    assert!(diag.message.contains("floating-point"));
}

#[test]
fn test_06_excessive_nesting_depth_rejected() {
    let open = "[".repeat(40);
    let close = "]".repeat(40);
    let raw = format!("{open}1{close}");
    let err = parse_strict_json(&raw, 32).unwrap_err();
    let diag: vorhem_assurance_core::error::ValidationDiagnostic = err.into();
    assert_eq!(diag.code, ErrorCode::InputLimitExceeded);
}

#[test]
fn test_07_unknown_field_rejected_by_draft_2020_12_schema() {
    let report = sample_report();
    let mut val = serde_json::to_value(&report).unwrap();
    val.as_object_mut()
        .unwrap()
        .insert("unexpected_extra".to_string(), json!("nope"));
    let raw = serde_json::to_string(&val).unwrap();
    let err = validate_report_str(&raw).unwrap_err();
    assert_eq!(err[0].code, ErrorCode::SchemaValidationError);
}

#[test]
fn test_08_legacy_outcome_alias_met_rejected() {
    let report = sample_report();
    let mut val = serde_json::to_value(&report).unwrap();
    val["rules"][0]["outcome"] = json!("MET");
    let raw = serde_json::to_string(&val).unwrap();
    let err = validate_report_str(&raw).unwrap_err();
    assert_eq!(err[0].code, ErrorCode::SchemaValidationError);
}

#[test]
fn test_09_tampered_manifest_digest_rejected() {
    let mut report = sample_report();
    report.assessment.manifest_digest = "f".repeat(64);
    let raw = serde_json::to_string(&report).unwrap();
    let err = validate_report_str(&raw).unwrap_err();
    assert!(err.iter().any(|d| d.code == ErrorCode::EvidenceDigestError));
}

#[test]
fn test_10_dangling_evidence_ref_rejected() {
    let mut report = sample_report();
    report.rules[0]
        .evidence_refs
        .push("ev-does-not-exist".to_string());
    report.assessment.manifest_digest = compute_manifest_digest(&report).unwrap();
    let raw = serde_json::to_string(&report).unwrap();
    let err = validate_report_str(&raw).unwrap_err();
    assert!(err
        .iter()
        .any(|d| d.code == ErrorCode::SemanticValidationError && d.message.contains("dangling")));
}

#[test]
fn test_11_cross_commit_evidence_subject_mismatch_rejected() {
    let mut report = sample_report();
    report.evidence[0].subject.commit_sha = "deadbeef".repeat(5);
    report.assessment.manifest_digest = compute_manifest_digest(&report).unwrap();
    let raw = serde_json::to_string(&report).unwrap();
    let err = validate_report_str(&raw).unwrap_err();
    assert!(err.iter().any(|d| {
        d.code == ErrorCode::SemanticValidationError && d.message.contains("evidence subject")
    }));
}

#[test]
fn test_12_pass_rule_backed_by_insufficient_evidence_rejected() {
    let mut report = sample_report();
    report.evidence[0].disposition = EvidenceDisposition::Insufficient;
    report.assessment.manifest_digest = compute_manifest_digest(&report).unwrap();
    let raw = serde_json::to_string(&report).unwrap();
    let err = validate_report_str(&raw).unwrap_err();
    assert!(err.iter().any(|d| {
        d.code == ErrorCode::SemanticValidationError && d.message.contains("non-ACCEPTED")
    }));
}
