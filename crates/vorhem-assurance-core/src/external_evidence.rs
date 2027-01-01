//! Narrow zizmor 1.34.0 offline SARIF adapter. Imported claims are not execution evidence.
use crate::{
    collector::{
        assessment_deadline, collect_tree_inventory_with_deadline, is_valid_commit_sha,
        read_blob_with_deadline, resolve_commit_with_deadline, BlobReadOutcome,
    },
    json_strict::parse_strict_json,
    model::ResourceLimits,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

pub const ADAPTER_VERSION: &str = "0.1.0";
pub const TOOL_VERSION: &str = "1.34.0";
pub const CONFIG_DESCRIPTOR: &str =
    "zizmor 1.34.0 --offline --no-config --strict-collection --format sarif";
const SCHEMA: &str =
    "https://docs.oasis-open.org/sarif/sarif/v2.1.0/os/schemas/sarif-schema-2.1.0.json";

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum ImportError {
    Invalid,
    Mismatch,
    Incomplete,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Provenance {
    pub version: String,
    pub commit: Option<String>,
    pub raw_report_sha256: Option<String>,
    pub tool: Option<String>,
    pub tool_version: Option<String>,
    pub config_sha256: Option<String>,
    pub exit_code: Option<i32>,
    pub scope: Option<Vec<ScopedFile>>,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopedFile {
    pub path: String,
    pub content_sha256: String,
}

#[derive(Debug, Serialize)]
pub struct AdvisoryEvidence {
    pub contract_version: &'static str,
    pub status: &'static str,
    pub source_binding: &'static str,
    pub execution_proof: &'static str,
    pub invocation_profile_proof: &'static str,
    pub coverage_proof: &'static str,
    pub authority: &'static str,
    pub commit: String,
    pub raw_report_sha256: String,
    pub provenance_sha256: Option<String>,
    pub tool: &'static str,
    pub tool_version: &'static str,
    pub declared_config_sha256: Option<String>,
    pub declared_exit_code: Option<i32>,
    pub sarif_execution_successful: bool,
    pub matched_scope: BTreeMap<String, String>,
    pub advisory_result_count: usize,
    pub advisory_rule_counts: BTreeMap<String, usize>,
}

fn invalid<T>() -> Result<T, ImportError> {
    Err(ImportError::Invalid)
}
fn shape(v: &Value, required: &[&str], optional: &[&str]) -> Result<(), ImportError> {
    let o = v.as_object().ok_or(ImportError::Invalid)?;
    if required.iter().any(|k| !o.contains_key(*k))
        || o.keys()
            .any(|k| !required.contains(&k.as_str()) && !optional.contains(&k.as_str()))
    {
        return invalid();
    }
    Ok(())
}
fn arr(v: &Value) -> Result<&Vec<Value>, ImportError> {
    v.as_array().ok_or(ImportError::Invalid)
}
fn string(v: &Value) -> Result<&str, ImportError> {
    v.as_str().ok_or(ImportError::Invalid)
}
fn equal(v: &Value, s: &str) -> Result<(), ImportError> {
    if string(v)? == s {
        Ok(())
    } else {
        invalid()
    }
}
fn one_of(v: &Value, choices: &[&str]) -> Result<(), ImportError> {
    if choices.contains(&string(v)?) {
        Ok(())
    } else {
        invalid()
    }
}
fn hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b,b'0'..=b'9'|b'a'..=b'f'))
}
fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn workflow(path: &str) -> bool {
    path.strip_prefix(".github/workflows/").is_some_and(|p| {
        p.len() <= 255
            && !p.starts_with('.')
            && (p.ends_with(".yml") || p.ends_with(".yaml"))
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    })
}
fn rule_id(id: &str) -> bool {
    id.strip_prefix("zizmor/").is_some_and(|s| {
        !s.is_empty()
            && s.len() <= 100
            && s.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    })
}
fn message(v: &Value) -> Result<(), ImportError> {
    shape(v, &["text"], &[])?;
    string(&v["text"])?;
    Ok(())
}
fn positive(v: &Value) -> Result<u64, ImportError> {
    v.as_u64()
        .filter(|n| *n > 0 && *n <= 100_001)
        .ok_or(ImportError::Invalid)
}

// Stable identity ignores mutable message, annotation, snippet, severity, and
// symbolic route text. The conservative admitted profile rejects repeated
// primary anchors for the same rule rather than inflating advisory counts.
#[derive(Debug, Eq, PartialEq, Ord, PartialOrd)]
struct RegionAnchor {
    path: String,
    start_line: u64,
    end_line: u64,
    start_column: u64,
    end_column: u64,
}

// Every nested object is checked, including ignored presentation-only data. No URI resolution.
fn location(v: &Value) -> Result<(RegionAnchor, bool), ImportError> {
    shape(v, &["physicalLocation", "logicalLocations", "message"], &[])?;
    message(&v["message"])?;
    let p = &v["physicalLocation"];
    shape(p, &["artifactLocation", "region"], &[])?;
    shape(&p["artifactLocation"], &["uri"], &[])?;
    let path = string(&p["artifactLocation"]["uri"])?;
    if !workflow(path) {
        return invalid();
    }
    let r = &p["region"];
    shape(
        r,
        &[
            "startLine",
            "endLine",
            "startColumn",
            "endColumn",
            "sourceLanguage",
            "snippet",
        ],
        &[],
    )?;
    let line = positive(&r["startLine"])?;
    let end = positive(&r["endLine"])?;
    let col = positive(&r["startColumn"])?;
    let end_col = positive(&r["endColumn"])?;
    if end < line || (line == end && end_col < col) {
        return invalid();
    }
    equal(&r["sourceLanguage"], "yaml")?;
    message(&r["snippet"])?;
    let logical = arr(&v["logicalLocations"])?;
    if logical.len() != 1 {
        return invalid();
    }
    let l = &logical[0];
    shape(l, &["properties"], &[])?;
    shape(&l["properties"], &["symbolic"], &[])?;
    let s = &l["properties"]["symbolic"];
    shape(
        s,
        &["annotation", "feature_kind", "key", "kind", "route"],
        &[],
    )?;
    string(&s["annotation"])?;
    one_of(&s["kind"], &["Primary", "Related"])?;
    let k = &s["key"];
    shape(k, &["Local"], &[])?;
    shape(&k["Local"], &["verbatim_path"], &[])?;
    equal(&k["Local"]["verbatim_path"], path)?;
    let f = &s["feature_kind"];
    if f.as_str() != Some("Normal") {
        shape(f, &["Subfeature"], &[])?;
        let sub = &f["Subfeature"];
        shape(sub, &["after", "fragment"], &[])?;
        sub["after"].as_u64().ok_or(ImportError::Invalid)?;
        shape(&sub["fragment"], &["Raw"], &[])?;
        string(&sub["fragment"]["Raw"])?;
    }
    let route = &s["route"];
    shape(route, &["route"], &[])?;
    for part in arr(&route["route"])? {
        if part.get("Key").is_some() {
            shape(part, &["Key"], &[])?;
            string(&part["Key"])?;
        } else {
            shape(part, &["Index"], &[])?;
            part["Index"].as_u64().ok_or(ImportError::Invalid)?;
        }
    }
    Ok((
        RegionAnchor {
            path: path.to_owned(),
            start_line: line,
            end_line: end,
            start_column: col,
            end_column: end_col,
        },
        s["kind"].as_str() == Some("Primary"),
    ))
}

struct Parsed {
    success: bool,
    count: usize,
    rules: BTreeMap<String, usize>,
    locations: BTreeMap<String, u64>,
}
fn parse_sarif(raw: &str) -> Result<Parsed, ImportError> {
    let v = parse_strict_json(raw, 32).map_err(|_| ImportError::Invalid)?;
    shape(&v, &["$schema", "runs", "version"], &[])?;
    equal(&v["$schema"], SCHEMA)?;
    equal(&v["version"], "2.1.0")?;
    let runs = arr(&v["runs"])?;
    if runs.len() != 1 {
        return invalid();
    }
    let run = &runs[0];
    shape(run, &["invocations", "results", "tool"], &[])?;
    let inv = arr(&run["invocations"])?;
    if inv.len() != 1 {
        return invalid();
    }
    shape(&inv[0], &["executionSuccessful"], &[])?;
    let success = inv[0]["executionSuccessful"]
        .as_bool()
        .ok_or(ImportError::Invalid)?;
    shape(&run["tool"], &["driver"], &[])?;
    let driver = &run["tool"]["driver"];
    shape(
        driver,
        &[
            "name",
            "version",
            "semanticVersion",
            "downloadUri",
            "informationUri",
        ],
        &["rules"],
    )?;
    equal(&driver["name"], "zizmor")?;
    equal(&driver["version"], TOOL_VERSION)?;
    equal(&driver["semanticVersion"], TOOL_VERSION)?;
    equal(
        &driver["downloadUri"],
        "https://github.com/zizmorcore/zizmor",
    )?;
    equal(&driver["informationUri"], "https://docs.zizmor.sh")?;
    let mut defined = BTreeSet::new();
    if let Some(rules) = driver.get("rules") {
        for r in arr(rules)? {
            shape(r, &["id", "name", "helpUri", "help", "properties"], &[])?;
            let id = string(&r["id"])?;
            if !rule_id(id) || !defined.insert(id.to_owned()) {
                return invalid();
            }
            let name = id.strip_prefix("zizmor/").unwrap_or_default();
            equal(&r["name"], name)?;
            equal(
                &r["helpUri"],
                &format!("https://docs.zizmor.sh/audits/#{}", name),
            )?;
            shape(&r["help"], &["text", "markdown"], &[])?;
            string(&r["help"]["text"])?;
            string(&r["help"]["markdown"])?;
            shape(&r["properties"], &["tags"], &[])?;
            if arr(&r["properties"]["tags"])? != &[Value::String("security".into())] {
                return invalid();
            }
        }
    }
    let results = arr(&run["results"])?;
    let mut parsed = Parsed {
        success,
        count: results.len(),
        rules: BTreeMap::new(),
        locations: BTreeMap::new(),
    };
    let mut result_anchors = BTreeSet::new();
    for r in results {
        shape(
            r,
            &[
                "kind",
                "level",
                "ruleId",
                "message",
                "properties",
                "locations",
                "codeFlows",
            ],
            &[],
        )?;
        equal(&r["kind"], "fail")?;
        one_of(&r["level"], &["warning", "error", "note"])?;
        message(&r["message"])?;
        let id = string(&r["ruleId"])?;
        if !defined.contains(id) {
            return invalid();
        }
        let p = &r["properties"];
        shape(
            p,
            &["zizmor/confidence", "zizmor/persona", "zizmor/severity"],
            &[],
        )?;
        one_of(&p["zizmor/confidence"], &["Low", "Medium", "High"])?;
        // zizmor's property is the finding persona, not an invocation
        // attestation. Non-Regular findings contradict the admitted profile;
        // Regular-only and empty results still cannot authenticate invocation.
        equal(&p["zizmor/persona"], "Regular")?;
        one_of(
            &p["zizmor/severity"],
            &["Informational", "Low", "Medium", "High"],
        )?;
        let locs = arr(&r["locations"])?;
        if locs.is_empty() {
            return invalid();
        }
        let mut expected = BTreeSet::new();
        let mut primary_count = 0;
        for l in locs {
            let (anchor, primary) = location(l)?;
            parsed
                .locations
                .entry(anchor.path.clone())
                .and_modify(|n| *n = (*n).max(anchor.end_line))
                .or_insert(anchor.end_line);
            if primary {
                primary_count += 1;
                if !result_anchors.insert((id.to_owned(), anchor)) {
                    return invalid();
                }
            }
            if !expected.insert(serde_json::to_string(l).map_err(|_| ImportError::Invalid)?) {
                return invalid();
            }
        }
        if primary_count == 0 {
            return invalid();
        }
        let flows = arr(&r["codeFlows"])?;
        if flows.is_empty() {
            return invalid();
        }
        let mut actual = BTreeSet::new();
        for flow in flows {
            shape(flow, &["threadFlows"], &[])?;
            let threads = arr(&flow["threadFlows"])?;
            if threads.is_empty() {
                return invalid();
            }
            for thread in threads {
                shape(thread, &["locations"], &[])?;
                let thread_locations = arr(&thread["locations"])?;
                if thread_locations.is_empty() {
                    return invalid();
                }
                for loc in thread_locations {
                    shape(loc, &["importance", "location"], &[])?;
                    one_of(
                        &loc["importance"],
                        &["essential", "important", "unimportant"],
                    )?;
                    location(&loc["location"])?;
                    if !actual.insert(
                        serde_json::to_string(&loc["location"])
                            .map_err(|_| ImportError::Invalid)?,
                    ) {
                        return invalid();
                    }
                }
            }
        }
        if expected != actual {
            return invalid();
        }
        *parsed.rules.entry(id.to_owned()).or_default() += 1;
    }
    if defined != parsed.rules.keys().cloned().collect() {
        return invalid();
    }
    Ok(parsed)
}

pub fn import_zizmor(
    repo: &Path,
    commit: &str,
    raw: &str,
    provenance: Option<&str>,
    limits: &ResourceLimits,
) -> Result<AdvisoryEvidence, ImportError> {
    if !is_valid_commit_sha(commit) {
        return invalid();
    }
    let p = parse_sarif(raw)?;
    let raw_digest = digest(raw.as_bytes());
    let manifest = provenance
        .map(|bytes| {
            let value = parse_strict_json(bytes, 32).map_err(|_| ImportError::Invalid)?;
            let m: Provenance = serde_json::from_value(value).map_err(|_| ImportError::Invalid)?;
            if m.version != ADAPTER_VERSION {
                return invalid();
            }
            if m.commit.as_deref().is_some_and(|s| s != commit)
                || m.raw_report_sha256
                    .as_deref()
                    .is_some_and(|s| s != raw_digest)
                || m.tool.as_deref().is_some_and(|s| s != "zizmor")
                || m.tool_version.as_deref().is_some_and(|s| s != TOOL_VERSION)
                || m.config_sha256
                    .as_deref()
                    .is_some_and(|s| s != digest(CONFIG_DESCRIPTOR.as_bytes()))
            {
                return Err(ImportError::Mismatch);
            }
            Ok(m)
        })
        .transpose()?;
    let deadline = assessment_deadline(limits);
    let sha = resolve_commit_with_deadline(repo, commit, limits, deadline)
        .map_err(|_| ImportError::Incomplete)?;
    let inv = collect_tree_inventory_with_deadline(repo, &sha, limits, deadline);
    if !inv.discovery_complete {
        return Err(ImportError::Incomplete);
    }
    let mut declared = BTreeMap::new();
    if let Some(scope) = manifest.as_ref().and_then(|m| m.scope.as_ref()) {
        if scope.len()
            > limits
                .max_candidate_files
                .min(ResourceLimits::default().max_candidate_files)
        {
            return invalid();
        }
        for f in scope {
            if !workflow(&f.path)
                || !hex64(&f.content_sha256)
                || declared
                    .insert(f.path.clone(), f.content_sha256.clone())
                    .is_some()
            {
                return invalid();
            }
        }
        if p.locations.keys().any(|path| !declared.contains_key(path)) {
            return Err(ImportError::Mismatch);
        }
    }
    let paths: BTreeSet<_> = declared.keys().chain(p.locations.keys()).collect();
    if paths.len()
        > limits
            .max_candidate_files
            .min(ResourceLimits::default().max_candidate_files)
    {
        return invalid();
    }
    let mut budget = 0;
    let mut matched = BTreeMap::new();
    for path in paths {
        let entry = inv.entries_by_path.get(path).ok_or(ImportError::Mismatch)?;
        if inv.case_collisions.contains(path) || !matches!(entry.mode.as_str(), "100644" | "100755")
        {
            return Err(ImportError::Mismatch);
        }
        match read_blob_with_deadline(repo, entry, limits, &mut budget, deadline) {
            BlobReadOutcome::Ok {
                content_sha256,
                logical_lines,
                ..
            } => {
                if declared.get(path).is_some_and(|h| h != &content_sha256)
                    || p.locations
                        .get(path)
                        .is_some_and(|line| *line > logical_lines as u64 + 1)
                {
                    return Err(ImportError::Mismatch);
                }
                if declared.contains_key(path) {
                    matched.insert(path.clone(), content_sha256);
                }
            }
            _ => return Err(ImportError::Incomplete),
        }
    }
    let bound = manifest.as_ref().is_some_and(|m| {
        m.commit.is_some()
            && m.raw_report_sha256.is_some()
            && m.tool.is_some()
            && m.tool_version.is_some()
            && m.config_sha256.is_some()
            && m.exit_code == Some(0)
            && !matched.is_empty()
    }) && p.success;
    Ok(AdvisoryEvidence {
        contract_version: ADAPTER_VERSION,
        status: "UNVERIFIED",
        source_binding: if bound {
            "DECLARED_SOURCE_MATCH"
        } else {
            "UNVERIFIED"
        },
        execution_proof: "UNVERIFIED",
        invocation_profile_proof: "UNVERIFIED",
        coverage_proof: "UNVERIFIED",
        authority: "ADVISORY_ONLY",
        commit: commit.into(),
        raw_report_sha256: raw_digest,
        provenance_sha256: provenance.map(|s| digest(s.as_bytes())),
        tool: "zizmor",
        tool_version: TOOL_VERSION,
        declared_config_sha256: manifest.as_ref().and_then(|m| m.config_sha256.clone()),
        declared_exit_code: manifest.as_ref().and_then(|m| m.exit_code),
        sarif_execution_successful: p.success,
        matched_scope: matched,
        advisory_result_count: p.count,
        advisory_rule_counts: p.rules,
    })
}
