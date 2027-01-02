//! Narrow, bounded static workspace declaration proof, not package resolution.
use crate::error::{CoreError, ErrorCode};
use crate::json_strict::parse_strict_json;
use crate::model::{ParserStatus, ResourceLimits};
use crate::parsers::toml_profile::literal_dir;
use crate::parsers::yaml_safe::parse_yaml_without_tags;
use serde_json::Value;

const MAX_JSON_BYTES: usize = 256 * 1024;

// Support a deliberately narrow stable Bun release pin (MAJOR.MINOR.PATCH).
// No ranges, tags, pre-release/build suffixes or numeric overflow are inferred.
fn bounded_bun_version(version: &str) -> bool {
    let mut components = version.split('.');
    (0..3).all(|_| {
        components.next().is_some_and(|component| {
            !component.is_empty()
                && component.bytes().all(|b| b.is_ascii_digit())
                && (component.len() == 1 || !component.starts_with('0'))
                && component.parse::<u64>().is_ok()
        })
    }) && components.next().is_none()
}

pub(crate) fn classify_manifest(
    bytes: &[u8],
    limits: &ResourceLimits,
    manager: &str,
    dir: &str,
    root: bool,
) -> (Result<(), ParserStatus>, bool) {
    if bytes.len() > MAX_JSON_BYTES || limits.max_nesting_depth == 0 {
        return (Err(ParserStatus::LimitExceeded), false);
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return (Err(ParserStatus::Failed), false);
    };
    let depth = limits
        .max_nesting_depth
        .min(ResourceLimits::default().max_nesting_depth);
    let parsed = match parse_strict_json(text, depth) {
        Ok(value) => value,
        Err(CoreError::Diagnostic {
            code: ErrorCode::InputLimitExceeded,
            ..
        }) => return (Err(ParserStatus::LimitExceeded), true),
        Err(_) => return (Err(ParserStatus::Failed), true),
    };
    let Some(obj) = parsed.as_object() else {
        return (Err(ParserStatus::Unsupported), true);
    };
    let manager_matches = match obj.get("packageManager") {
        None => true,
        Some(Value::String(s)) => s.split_once('@').is_some_and(|(name, version)| {
            name == manager
                && if manager == "bun" {
                    bounded_bun_version(version)
                } else {
                    version.as_bytes().first().is_some_and(u8::is_ascii_digit)
                }
        }),
        _ => false,
    };
    let name_ok = obj
        .get("name")
        .and_then(Value::as_str)
        .is_some_and(|name| !name.is_empty());
    if !manager_matches || !name_ok || !literal_dir(dir) {
        return (Err(ParserStatus::Unsupported), true);
    }
    let verified = if manager == "pnpm" {
        // A deliberately narrow profile: no competing legacy manifest settings.
        !obj.contains_key("workspaces")
            && !obj.contains_key("pnpm")
            && !obj.contains_key("devEngines")
            && (root
                || obj
                    .get("version")
                    .and_then(Value::as_str)
                    .is_some_and(|v| !v.is_empty()))
    } else if root {
        // Yarn Classic requires a private root. Keep this as a conservative subset
        // for Yarn, and require only an array of explicit literal paths.
        let private_ok =
            manager != "yarn" || obj.get("private").and_then(Value::as_bool) == Some(true);
        let member = obj
            .get("workspaces")
            .and_then(Value::as_array)
            .is_some_and(|paths| {
                paths
                    .iter()
                    .all(|path| path.as_str().is_some_and(literal_dir))
                    && paths.iter().any(|path| path.as_str() == Some(dir))
            });
        private_ok && member
    } else {
        // A nested workspace declaration is not a proven leaf of the root.
        !obj.contains_key("workspaces")
            && obj
                .get("version")
                .and_then(Value::as_str)
                .is_some_and(|version| !version.is_empty())
    };
    (
        if verified {
            Ok(())
        } else {
            Err(ParserStatus::Unsupported)
        },
        true,
    )
}

/// Only explicit literal pnpm workspace declarations with default or explicitly
/// enabled shared lockfile are proven. Configuration layering, globs, negation,
/// and non-standard YAML are deliberately outside this static profile.
pub(crate) fn classify_pnpm_workspace(
    bytes: &[u8],
    limits: &ResourceLimits,
    dir: &str,
) -> (Result<(), ParserStatus>, bool) {
    if bytes.len() > MAX_JSON_BYTES || limits.max_nesting_depth == 0 {
        return (Err(ParserStatus::LimitExceeded), false);
    }
    let Ok(text) = std::str::from_utf8(bytes) else {
        return (Err(ParserStatus::Failed), false);
    };
    let mut bounded = limits.clone();
    bounded.max_nesting_depth = bounded
        .max_nesting_depth
        .min(ResourceLimits::default().max_nesting_depth);
    bounded.max_yaml_aliases = bounded
        .max_yaml_aliases
        .min(ResourceLimits::default().max_yaml_aliases);
    let parsed = parse_yaml_without_tags(text, &bounded);
    if parsed.status != ParserStatus::Success {
        return (Err(parsed.status), true);
    }
    let verified = parsed.root.as_ref().is_some_and(|root| {
        let node = &root.node;
        node.as_map().is_some_and(|entries| {
            entries
                .iter()
                .all(|(k, _)| matches!(k.as_str(), "packages" | "sharedWorkspaceLockfile"))
        }) && node
            .get("sharedWorkspaceLockfile")
            .is_none_or(|v| v.node.as_bool() == Some(true))
            && node
                .get("packages")
                .and_then(|v| v.node.as_seq())
                .is_some_and(|paths| {
                    paths
                        .iter()
                        .all(|p| p.node.as_str().is_some_and(literal_dir))
                        && paths.iter().any(|p| p.node.as_str() == Some(dir))
                })
    });
    (
        if verified {
            Ok(())
        } else {
            Err(ParserStatus::Unsupported)
        },
        true,
    )
}
