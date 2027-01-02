use std::collections::HashMap;

/// Shared path classifier for both bounded Dockerfile rules. Explicit canonical
/// names retain their scope; folded-only conventional source names are not aliases.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DockerfileCandidate {
    Canonical,
    CaseAlias,
    Other,
}

pub(crate) fn classify_path(path: &str) -> DockerfileCandidate {
    let name = path.rsplit('/').next().unwrap_or(path);
    if name == "Dockerfile" || name.starts_with("Dockerfile.") || name.ends_with(".Dockerfile") {
        return DockerfileCandidate::Canonical;
    }
    let folded = name.to_ascii_lowercase();
    if folded == "dockerfile" || folded.ends_with(".dockerfile") {
        return DockerfileCandidate::CaseAlias;
    }
    if folded.starts_with("dockerfile.") {
        let extension = folded.rsplit('.').next().unwrap_or("");
        if matches!(
            extension,
            "rs" | "c"
                | "h"
                | "cc"
                | "cpp"
                | "cxx"
                | "hpp"
                | "go"
                | "py"
                | "js"
                | "jsx"
                | "ts"
                | "tsx"
                | "mjs"
                | "cjs"
                | "java"
                | "kt"
                | "kts"
                | "cs"
                | "rb"
                | "php"
                | "swift"
                | "scala"
                | "dart"
                | "lua"
                | "sh"
                | "bash"
                | "ps1"
        ) {
            return DockerfileCandidate::Other;
        }
        return DockerfileCandidate::CaseAlias;
    }
    DockerfileCandidate::Other
}

/// Excluded paths are absent from the collector's regular-path collision set.
/// An excluded folded alias of an explicit canonical candidate remains ambiguous.
pub(crate) fn inventory_ambiguous(inventory: &crate::collector::TreeInventory) -> bool {
    let canonical: std::collections::HashSet<_> = inventory
        .ordered_paths
        .iter()
        .filter(|p| classify_path(p) == DockerfileCandidate::Canonical)
        .map(|p| p.to_ascii_lowercase())
        .collect();
    inventory.excluded_paths.iter().any(|entry| {
        entry.split_once(':').is_some_and(|(_, path)| {
            classify_path(path) != DockerfileCandidate::Other
                || canonical.contains(&path.to_ascii_lowercase())
        })
    }) || inventory
        .case_collisions
        .iter()
        .any(|p| classify_path(p) != DockerfileCandidate::Other)
        || inventory
            .ordered_paths
            .iter()
            .any(|p| classify_path(p) == DockerfileCandidate::CaseAlias)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EffectiveUserClass {
    NonRoot,
    Root,
    Variable,
    Missing,
    Unresolved,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerfileStage {
    pub stage_index: i64,
    pub stage_name: Option<String>,
    pub base_stage_ref: Option<i64>,
    pub(crate) base_image: String,
    pub user_instruction_present: bool,
    pub user_line_number: Option<u64>,
    pub effective_user_class: EffectiveUserClass,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DockerfileParseResult {
    pub stages: Vec<DockerfileStage>,
    pub parse_ok: bool,
    pub error_reason: Option<String>,
}

/// Bounded line-oriented Dockerfile parser handling line continuations,
/// multi-stage `FROM ... AS <name>` inheritance, and final-stage `USER` resolution.
pub fn parse_dockerfile(content: &str) -> DockerfileParseResult {
    let invalid = |reason: &str| DockerfileParseResult {
        stages: Vec::new(),
        parse_ok: false,
        error_reason: Some(reason.into()),
    };
    // The bounded declaration-only profile cannot interpret heredocs or custom
    // frontends/escape semantics. Never treat data inside them as instructions.
    for line in content.lines() {
        let line = line.trim();
        if let Some(comment) = line.strip_prefix('#') {
            let directive = comment.trim();
            if let Some((key, value)) = directive.split_once('=') {
                let value = value.trim();
                if key.trim().eq_ignore_ascii_case("escape") && value != "\\"
                    || key.trim().eq_ignore_ascii_case("syntax")
                        && !matches!(
                            value,
                            "docker/dockerfile:1" | "docker.io/docker/dockerfile:1"
                        )
                {
                    return invalid("unsupported Dockerfile parser directive");
                }
            }
        } else if line.contains("<<") {
            return invalid("heredoc or shell redirection outside bounded profile");
        }
    }
    let Some(logical_lines) = join_continuations(content) else {
        return invalid("unresolved Dockerfile line continuation");
    };
    let mut stages: Vec<DockerfileStage> = Vec::new();
    let mut stage_names: HashMap<String, usize> = HashMap::new();

    for (line_no, line) in logical_lines {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let Some((kw_raw, rest_raw)) = split_instruction(trimmed) else {
            continue;
        };
        let kw = kw_raw.to_ascii_uppercase();
        let rest = rest_raw.trim();

        if stages.is_empty() && !matches!(kw.as_str(), "FROM" | "ARG") {
            return invalid("unsupported instruction before FROM");
        }
        match kw.as_str() {
            "FROM" => {
                let Some((base_image, alias)) = parse_from_args(rest) else {
                    return invalid("malformed FROM instruction");
                };
                let base_stage_ref = stage_names
                    .get(&base_image.to_ascii_lowercase())
                    .map(|idx| *idx as i64);

                let stage_idx = stages.len();
                if let Some(ref name) = alias {
                    if stage_names
                        .insert(name.to_ascii_lowercase(), stage_idx)
                        .is_some()
                    {
                        return invalid("duplicate Dockerfile stage alias");
                    }
                }

                let (inherited_present, inherited_line, inherited_class) =
                    if let Some(parent_idx) = base_stage_ref {
                        let parent = &stages[parent_idx as usize];
                        (
                            parent.user_instruction_present,
                            parent.user_line_number,
                            parent.effective_user_class,
                        )
                    } else {
                        (false, None, EffectiveUserClass::Missing)
                    };

                stages.push(DockerfileStage {
                    stage_index: stage_idx as i64,
                    stage_name: alias,
                    base_stage_ref,
                    base_image,
                    user_instruction_present: inherited_present,
                    user_line_number: inherited_line,
                    effective_user_class: inherited_class,
                });
            }
            "USER" => {
                let Some(current) = stages.last_mut() else {
                    return DockerfileParseResult {
                        stages,
                        parse_ok: false,
                        error_reason: Some("USER instruction appeared before FROM".to_string()),
                    };
                };
                current.user_instruction_present = true;
                current.user_line_number = Some(line_no);
                current.effective_user_class = classify_user_spec(rest);
            }
            _ => {}
        }
    }

    if stages.is_empty() {
        return DockerfileParseResult {
            stages,
            parse_ok: false,
            error_reason: Some("no FROM stage found in Dockerfile".to_string()),
        };
    }

    DockerfileParseResult {
        stages,
        parse_ok: true,
        error_reason: None,
    }
}

pub(crate) fn join_continuations(content: &str) -> Option<Vec<(u64, String)>> {
    let mut out = Vec::new();
    let mut buf = String::new();
    let mut start_line: Option<u64> = None;
    for (idx, raw) in content.lines().enumerate() {
        let line_no = (idx + 1) as u64;
        let stripped = raw.trim();
        if stripped.starts_with('#') || stripped.is_empty() {
            // Standalone comments are not instructions, even if they end in '\'.
            continue;
        }
        if start_line.is_none() {
            start_line = Some(line_no);
        }
        let trimmed_end = raw.trim_end();
        if let Some(stripped) = trimmed_end.strip_suffix('\\') {
            buf.push_str(stripped);
            buf.push(' ');
        } else {
            buf.push_str(raw);
            out.push((start_line.unwrap_or(line_no), std::mem::take(&mut buf)));
            start_line = None;
        }
    }
    if start_line.is_some() {
        return None;
    }
    Some(out)
}

pub(crate) fn split_instruction(line: &str) -> Option<(&str, &str)> {
    let mut parts = line.splitn(2, char::is_whitespace);
    let kw = parts.next()?;
    let rest = parts.next().unwrap_or("");
    Some((kw, rest))
}

fn parse_from_args(rest: &str) -> Option<(String, Option<String>)> {
    let mut tokens = rest.split_whitespace().peekable();
    if tokens.peek().is_some_and(|t| t.starts_with("--platform=")) {
        let platform = tokens.next()?.strip_prefix("--platform=")?;
        if platform.is_empty() {
            return None;
        }
    }
    let image = tokens.next()?;
    if image.starts_with('-') || image.contains('#') || image.contains('"') || image.contains('\'')
    {
        return None;
    }
    let alias = match tokens.next() {
        None => None,
        Some(as_kw) if as_kw.eq_ignore_ascii_case("AS") => {
            let name = tokens.next()?;
            if !name.starts_with(|c: char| c.is_ascii_alphanumeric())
                || !name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                || tokens.next().is_some()
            {
                return None;
            }
            Some(name.to_string())
        }
        _ => return None,
    };
    Some((image.to_string(), alias))
}

fn classify_user_spec(spec: &str) -> EffectiveUserClass {
    let cleaned = spec.trim();
    if cleaned.is_empty() {
        return EffectiveUserClass::Unresolved;
    }
    if cleaned.contains('$') {
        return EffectiveUserClass::Variable;
    }
    let numeric = |part: &str| part.bytes().all(|b| b.is_ascii_digit());
    let valid = |part: &str| {
        if part.is_empty() {
            false
        } else if numeric(part) {
            part.parse::<u32>().is_ok_and(|n| n < u32::MAX)
        } else {
            part.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                && part
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        }
    };
    let mut parts = cleaned.split(':');
    let user = parts.next().unwrap_or_default();
    if !valid(user) || parts.next().is_some_and(|group| !valid(group)) || parts.next().is_some() {
        return EffectiveUserClass::Unresolved;
    }
    if user.eq_ignore_ascii_case("root") || user.parse::<u32>().ok() == Some(0) {
        EffectiveUserClass::Root
    } else {
        EffectiveUserClass::NonRoot
    }
}
