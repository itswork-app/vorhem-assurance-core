use crate::error::{ErrorCode, ValidationDiagnostic};
use crate::json_strict::parse_strict_json;
use serde_json::Value;

const EMBEDDED_REPORT_SCHEMA: &str =
    include_str!("../../../schemas/2020-12/assurance-report-0.19.schema.json");

/// Validates a raw JSON report string against:
/// 1. Strict UTF-8 JSON parser (rejects duplicate keys, floats, and depth > max_depth)
/// 2. Embedded offline Draft 2020-12 JSON Schema (`urn:aivogt:assurance:schema:assurance-report:0.19`)
pub fn validate_report_json_str(
    raw: &str,
    max_depth: usize,
) -> Result<Value, Vec<ValidationDiagnostic>> {
    let instance = parse_strict_json(raw, max_depth).map_err(|e| vec![e.into()])?;

    if instance.get("schema_version").and_then(Value::as_str) == Some("0.18.0") {
        return Err(vec![ValidationDiagnostic::new(ErrorCode::SchemaValidationError,
            "$.schema_version", "Legacy VORHEM report schema 0.18.0 is incompatible; rescan the original immutable subject with AivoGT.")]);
    }
    let schema_val: Value = serde_json::from_str(EMBEDDED_REPORT_SCHEMA).map_err(|e| {
        vec![ValidationDiagnostic::new(
            ErrorCode::SchemaValidationError,
            "$schema",
            format!("embedded report schema parse error: {e}"),
        )]
    })?;

    let validator = jsonschema::draft202012::options()
        .should_validate_formats(true)
        .build(&schema_val)
        .map_err(|e| {
            vec![ValidationDiagnostic::new(
                ErrorCode::SchemaValidationError,
                "$schema",
                format!("failed to compile embedded Draft 2020-12 schema: {e}"),
            )]
        })?;

    let diagnostics: Vec<ValidationDiagnostic> = validator
        .iter_errors(&instance)
        .take(32)
        .map(|err| {
            let mut path = err.instance_path().to_string();
            if path.is_empty() {
                path = "$".to_string();
            } else {
                path = format!("${path}");
            }
            ValidationDiagnostic::new(ErrorCode::SchemaValidationError, path, err.to_string())
        })
        .collect();

    if diagnostics.is_empty() {
        Ok(instance)
    } else {
        Err(diagnostics)
    }
}
