//! Bounded static Poetry classification; not package installation or evaluation.
use crate::model::{ParserStatus, ResourceLimits};
const MAX_TOML_BYTES: usize = 256 * 1024;
pub(crate) fn parse_toml_bounded(
    bytes: &[u8],
    limits: &ResourceLimits,
) -> (Result<toml::Table, ParserStatus>, bool) {
    if bytes.len() > MAX_TOML_BYTES || limits.max_nesting_depth == 0 {
        return (Err(ParserStatus::LimitExceeded), false);
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return (Err(ParserStatus::Failed), false);
    };
    // The pinned parser has its own recursion guard; unbounded is not enabled.
    let Ok(table) = text.parse::<toml::Table>() else {
        return (Err(ParserStatus::Failed), true);
    };
    // Enforce the application depth policy on the typed tree as well; iterative
    // traversal avoids recursive custom walking. Not a hard parser preemption.
    let mut stack: Vec<(&toml::Value, usize)> = table.values().map(|v| (v, 1)).collect();
    let max = limits
        .max_nesting_depth
        .min(ResourceLimits::default().max_nesting_depth);
    while let Some((v, depth)) = stack.pop() {
        if depth > max {
            return (Err(ParserStatus::LimitExceeded), true);
        }
        match v {
            toml::Value::Table(t) => stack.extend(t.values().map(|v| (v, depth + 1))),
            toml::Value::Array(a) => stack.extend(a.iter().map(|v| (v, depth + 1))),
            _ => {}
        }
    }
    (Ok(table), true)
}

pub(crate) fn classify_poetry(
    bytes: &[u8],
    limits: &ResourceLimits,
) -> (Result<bool, ParserStatus>, bool) {
    let (parsed, attempted) = parse_toml_bounded(bytes, limits);
    let table = match parsed {
        Ok(table) => table,
        Err(status) => return (Err(status), attempted),
    };
    let tool_poetry = match table.get("tool") {
        None => false,
        Some(toml::Value::Table(tool)) => match tool.get("poetry") {
            None => false,
            Some(toml::Value::Table(_)) => true,
            _ => return (Err(ParserStatus::Failed), true),
        },
        _ => return (Err(ParserStatus::Failed), true),
    };
    let poetry_backend = match table.get("build-system") {
        None => false,
        Some(toml::Value::Table(build)) => match build.get("build-backend") {
            None => false,
            Some(toml::Value::String(s)) => s == "poetry.core.masonry.api",
            _ => return (Err(ParserStatus::Failed), true),
        },
        _ => return (Err(ParserStatus::Failed), true),
    };
    (Ok(tool_poetry || poetry_backend), true)
}

// Deliberately reject glob, relative-navigation and nonportable paths.
// This is a narrow static proof of explicit literal membership, not Cargo evaluation.
pub(crate) fn literal_dir(path: &str) -> bool {
    !path.is_empty()
        && path.split('/').all(|part| {
            !part.is_empty()
                && part != "."
                && part != ".."
                && part
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
        })
}
fn literal_paths(value: Option<&toml::Value>) -> Option<Vec<&str>> {
    match value {
        None => Some(vec![]),
        Some(toml::Value::Array(paths)) => paths
            .iter()
            .map(|v| v.as_str().filter(|path| literal_dir(path)))
            .collect(),
        _ => None,
    }
}
pub(crate) fn cargo_root_explicit_member(table: &toml::Table, dir: &str) -> bool {
    if !literal_dir(dir) {
        return false;
    }
    if table
        .get("package")
        .is_some_and(|p| !p.is_table() || p.get("workspace").is_some())
    {
        return false;
    }
    let Some(workspace) = table.get("workspace").and_then(toml::Value::as_table) else {
        return false;
    };
    let Some(members) = literal_paths(workspace.get("members")) else {
        return false;
    };
    let Some(excludes) = literal_paths(workspace.get("exclude")) else {
        return false;
    };
    members.contains(&dir)
        && !excludes.iter().any(|excluded| {
            *excluded == dir
                || dir
                    .strip_prefix(excluded)
                    .is_some_and(|rest| rest.starts_with('/'))
        })
}
pub(crate) fn cargo_member_uses_parent(table: &toml::Table) -> bool {
    if table.contains_key("workspace") {
        return false;
    }
    let Some(package) = table.get("package").and_then(toml::Value::as_table) else {
        return false;
    };
    package
        .get("name")
        .and_then(toml::Value::as_str)
        .is_some_and(|name| !name.is_empty())
        && !package.contains_key("workspace")
}
