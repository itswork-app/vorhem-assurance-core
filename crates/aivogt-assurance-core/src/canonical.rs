use crate::error::{CoreError, ErrorCode};
use crate::model::{AssuranceReport, EvidenceRecord, RuleResult};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Serializes a JSON Value into canonical RFC 8785 (JCS) UTF-8 bytes.
/// Rejects floating-point numbers under the integer-only report policy.
pub fn to_jcs_bytes(value: &Value) -> Result<Vec<u8>, CoreError> {
    let mut out = Vec::new();
    write_jcs(value, &mut out, "$")?;
    Ok(out)
}

fn write_jcs(value: &Value, out: &mut Vec<u8>, path: &str) -> Result<(), CoreError> {
    match value {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(num) => {
            if let Some(i) = num.as_i64() {
                out.extend_from_slice(i.to_string().as_bytes());
            } else if let Some(u) = num.as_u64() {
                out.extend_from_slice(u.to_string().as_bytes());
            } else {
                return Err(CoreError::Diagnostic {
                    code: ErrorCode::ParseError,
                    path: path.to_string(),
                    message: "floating-point numbers are prohibited in JCS projection".to_string(),
                });
            }
        }
        Value::String(s) => write_jcs_string(s, out),
        Value::Array(arr) => {
            out.push(b'[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_jcs(item, out, &format!("{path}[{idx}]"))?;
            }
            out.push(b']');
        }
        Value::Object(map) => {
            // RFC 8785 Section 3.2.3: sort property names by UTF-16 code unit sequence.
            let mut entries: Vec<(&String, &Value)> = map.iter().collect();
            entries.sort_by(|(a, _), (b, _)| a.encode_utf16().cmp(b.encode_utf16()));

            out.push(b'{');
            for (idx, (k, v)) in entries.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                write_jcs_string(k, out);
                out.push(b':');
                write_jcs(v, out, &format!("{path}.{k}"))?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

/// RFC 8785 Section 3.2.2.2 string serialization.
fn write_jcs_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\x08' => out.extend_from_slice(b"\\b"),
            '\x0c' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if (c as u32) < 0x20 => {
                let escaped = format!("\\u{:04x}", c as u32);
                out.extend_from_slice(escaped.as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                let encoded = c.encode_utf8(&mut buf);
                out.extend_from_slice(encoded.as_bytes());
            }
        }
    }
    out.push(b'"');
}

#[derive(Serialize)]
struct ManifestProjection<'a> {
    schema_version: &'a str,
    status: &'a crate::model::AssessmentStatus,
    scanner_version: &'a str,
    profile_version: &'a str,
    rule_pack_version: &'a str,
    subject: &'a crate::model::Subject,
    scope: &'a crate::model::Scope,
    coverage: &'a crate::model::Coverage,
    rules: Vec<RuleProjection<'a>>,
    evidence: Vec<EvidenceProjection<'a>>,
}

#[derive(Serialize)]
struct RuleProjection<'a> {
    rule_id: &'a str,
    rule_version: &'a str,
    outcome: &'a crate::model::RuleOutcome,
    severity: &'a crate::model::Severity,
    reason_code: &'a str,
    evidence_refs: Vec<&'a str>,
    limitations: &'a [String],
    unresolved_conditions: &'a [String],
}

#[derive(Serialize)]
struct EvidenceProjection<'a> {
    evidence_id: &'a str,
    source_type: &'a str,
    source_locator: &'a crate::model::SourceLocator,
    blob_sha: &'a Option<String>,
    content_sha256: &'a Option<String>,
    byte_length: &'a Option<u64>,
    rule_id: &'a str,
    rule_version: &'a str,
    profile_version: &'a str,
    parser_status: &'a crate::model::ParserStatus,
    discovery_status: &'a crate::model::DiscoveryStatus,
    disposition: &'a crate::model::EvidenceDisposition,
    limitations: &'a [String],
    facts: &'a std::collections::BTreeMap<String, crate::model::FactValue>,
}

/// Computes the deterministic SHA-256 JCS manifest projection digest
/// (`sha-256+jcs-projection-v1`), excluding non-deterministic `created_at`
/// timestamps and run-local `assessment_id` / `collected_at`.
pub fn compute_manifest_digest(report: &AssuranceReport) -> Result<String, CoreError> {
    let mut rules: Vec<&RuleResult> = report.rules.iter().collect();
    rules.sort_by(|a, b| a.rule_id.cmp(&b.rule_id));

    let rule_proj: Vec<RuleProjection<'_>> = rules
        .into_iter()
        .map(|r| {
            let mut refs: Vec<&str> = r.evidence_refs.iter().map(String::as_str).collect();
            refs.sort_unstable();
            RuleProjection {
                rule_id: &r.rule_id,
                rule_version: &r.rule_version,
                outcome: &r.outcome,
                severity: &r.severity,
                reason_code: &r.reason_code,
                evidence_refs: refs,
                limitations: &r.limitations,
                unresolved_conditions: &r.unresolved_conditions,
            }
        })
        .collect();

    let mut ev: Vec<&EvidenceRecord> = report.evidence.iter().collect();
    ev.sort_by(|a, b| a.evidence_id.cmp(&b.evidence_id));

    let ev_proj: Vec<EvidenceProjection<'_>> = ev
        .into_iter()
        .map(|e| EvidenceProjection {
            evidence_id: &e.evidence_id,
            source_type: &e.source_type,
            source_locator: &e.source_locator,
            blob_sha: &e.blob_sha,
            content_sha256: &e.content_sha256,
            byte_length: &e.byte_length,
            rule_id: &e.rule_id,
            rule_version: &e.rule_version,
            profile_version: &e.profile_version,
            parser_status: &e.parser_status,
            discovery_status: &e.discovery_status,
            disposition: &e.disposition,
            limitations: &e.limitations,
            facts: &e.facts,
        })
        .collect();

    let projection = ManifestProjection {
        schema_version: &report.schema_version,
        status: &report.assessment.status,
        scanner_version: &report.assessment.scanner_version,
        profile_version: &report.assessment.profile_version,
        rule_pack_version: &report.assessment.rule_pack_version,
        subject: &report.subject,
        scope: &report.scope,
        coverage: &report.coverage,
        rules: rule_proj,
        evidence: ev_proj,
    };

    let value = serde_json::to_value(projection).map_err(|e| CoreError::Diagnostic {
        code: ErrorCode::EvidenceDigestError,
        path: "$.assessment.manifest_digest".to_string(),
        message: format!("failed to serialize manifest projection: {e}"),
    })?;

    let jcs_bytes = to_jcs_bytes(&value)?;
    let hash = Sha256::digest(&jcs_bytes);
    Ok(hex::encode(hash))
}
