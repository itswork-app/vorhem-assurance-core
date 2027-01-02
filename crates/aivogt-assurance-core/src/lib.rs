mod bounded_process;
pub mod canonical;
pub mod collector;
pub mod engine;
pub mod error;
pub mod external_evidence;
pub mod json_strict;
pub mod model;
pub mod parsers;
pub mod render;
pub mod rules;
pub mod schema_validator;
pub mod semantic_validator;
pub mod source_verify;

use crate::error::{ErrorCode, ValidationDiagnostic};
use crate::model::{AssuranceReport, ResourceLimits};

/// Full deterministic validation pipeline for a serialized AivoGT Assurance report:
/// 1. Strict JSON parsing (UTF-8, no duplicate keys, no floats, bounded depth)
/// 2. Offline Draft 2020-12 JSON Schema validation
/// 3. Typed deserialization
/// 4. Semantic referential-integrity, disposition, and JCS manifest digest validation
pub fn validate_report_str(raw: &str) -> Result<AssuranceReport, Vec<ValidationDiagnostic>> {
    let limits = ResourceLimits::default();
    let value = schema_validator::validate_report_json_str(raw, limits.max_nesting_depth)?;
    let report: AssuranceReport = serde_json::from_value(value).map_err(|e| {
        vec![ValidationDiagnostic::new(
            ErrorCode::ParseError,
            "$",
            format!("failed to deserialize report model: {e}"),
        )]
    })?;
    semantic_validator::validate_report_semantics(&report)?;
    Ok(report)
}
