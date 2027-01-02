//! Bounded Dart/Pub and Flutter declaration profile. No target execution.
use super::yaml_safe::parse_yaml_without_tags;
use crate::model::{ParserStatus, ResourceLimits};

pub(crate) fn classify_pub_yaml(
    bytes: &[u8],
    limits: &ResourceLimits,
    manifest: bool,
) -> (Result<(), ParserStatus>, bool) {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return (Err(ParserStatus::Failed), false);
    };
    let report = parse_yaml_without_tags(text, limits);
    if report.status != ParserStatus::Success || report.duplicate_keys || report.explicit_tags {
        return (
            Err(if report.status == ParserStatus::Success {
                ParserStatus::Unsupported
            } else {
                report.status
            }),
            true,
        );
    }
    let Some(root) = report.root.as_ref().map(|r| &r.node) else {
        return (Err(ParserStatus::Unsupported), true);
    };
    let recognized = if manifest {
        root.get("name")
            .and_then(|n| n.node.as_str())
            .is_some_and(|name| {
                name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
            })
            && root.get("workspace").is_none()
            && root.get("resolution").is_none()
    } else {
        root.get("packages")
            .is_some_and(|n| n.node.as_map().is_some())
            && root.get("sdks").is_some_and(|n| n.node.as_map().is_some())
    };
    (
        if recognized {
            Ok(())
        } else {
            Err(ParserStatus::Unsupported)
        },
        true,
    )
}

// Narrow direct Flutter/Dart declaration grammar; unknown switches, shell
// expressions, nonexecution modes and ambiguous arguments remain unsupported.
pub(crate) fn bounded_dart_test_args(args: &[&str], flutter: bool) -> bool {
    let mut words = args.iter().copied();
    while let Some(word) = words.next() {
        if !word.starts_with('-') {
            let valid_root = word == "test"
                || word.starts_with("test/")
                || (flutter
                    && (word == "integration_test" || word.starts_with("integration_test/")));
            if !valid_root
                || word
                    .split('/')
                    .any(|p| p.is_empty() || p == "." || p == "..")
            {
                return false;
            }
            continue;
        }
        if flutter && matches!(word, "--no-pub" | "--coverage") {
            continue;
        }
        if flutter {
            if let Some(def) = word.strip_prefix("--dart-define=") {
                let Some((key, value)) = def.split_once('=') else {
                    return false;
                };
                if key
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
                    && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                    && !value.is_empty()
                {
                    continue;
                }
                return false;
            }
        }
        let (name, inline) = word
            .split_once('=')
            .map_or((word, None), |(key, value)| (key, Some(value)));
        if matches!(name, "-j" | "--concurrency") {
            let Some(value) = inline.or_else(|| words.next()) else {
                return false;
            };
            if name == "-j" && inline.is_some() {
                return false;
            }
            if value.is_empty()
                || !value.bytes().all(|b| b.is_ascii_digit())
                || !value.parse::<u32>().is_ok_and(|n| n > 0)
            {
                return false;
            }
            continue;
        }
        // Omit all unverified switches, including arbitrary reporter and run modes.
        return false;
    }
    true
}
