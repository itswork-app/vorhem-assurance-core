use crate::model::{ParserStatus, ResourceLimits};
use std::collections::HashSet;
use yaml_rust2::parser::{Event, Parser};
use yaml_rust2::scanner::TScalarStyle;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocatedNode {
    pub line: u64,
    pub node: YamlNode,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum YamlNode {
    Null,
    Bool(bool),
    Int(i64),
    Str(String),
    Seq(Vec<LocatedNode>),
    Map(Vec<(String, LocatedNode)>),
}

impl YamlNode {
    pub fn as_map(&self) -> Option<&[(String, LocatedNode)]> {
        match self {
            YamlNode::Map(entries) => Some(entries),
            _ => None,
        }
    }

    pub fn as_seq(&self) -> Option<&[LocatedNode]> {
        match self {
            YamlNode::Seq(items) => Some(items),
            _ => None,
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            YamlNode::Str(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            YamlNode::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_int(&self) -> Option<i64> {
        match self {
            YamlNode::Int(i) => Some(*i),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&LocatedNode> {
        self.as_map()?
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v)
    }
}

#[derive(Debug, Clone)]
pub struct YamlParseReport {
    pub root: Option<LocatedNode>,
    pub status: ParserStatus,
    pub duplicate_keys: bool,
    // Metadata only for rules opting into tag-strict evaluation.
    pub explicit_tags: bool,
    pub unsupported_features: Vec<String>,
    pub error_code: Option<String>,
}

enum Frame {
    Seq {
        line: u64,
        items: Vec<LocatedNode>,
    },
    Map {
        line: u64,
        entries: Vec<(String, LocatedNode)>,
        seen_keys: HashSet<String>,
        pending_key: Option<String>,
    },
}

/// Maximum number of consumed YAML parser events, including stream/document
/// boundaries. This is a structural work ceiling, not a process memory limit.
pub const MAX_YAML_EVENTS: usize = 100_000;

/// Bounded streaming YAML 1.2 parser:
/// - enforces a hard event ceiling before constructing additional nodes
/// - enforces the direct parser input byte ceiling
/// - enforces max_nesting_depth (default 32)
/// - enforces max_yaml_aliases (default 50 combined anchors/aliases)
/// - detects duplicate keys across every mapping
/// - preserves exact 1-based line numbers
/// - treats `on` as a string (YAML 1.2), never as a boolean
pub fn parse_yaml_bounded(content: &str, limits: &ResourceLimits) -> YamlParseReport {
    let mut remaining = MAX_YAML_EVENTS;
    parse_yaml_profile(content, limits, false, &mut remaining)
}

// The pnpm attribution profile must not discard explicit YAML tag semantics.
pub(crate) fn parse_yaml_without_tags(content: &str, limits: &ResourceLimits) -> YamlParseReport {
    let mut remaining = MAX_YAML_EVENTS;
    parse_yaml_profile(content, limits, true, &mut remaining)
}

/// Shared event accounting for the workflow loader, which retains parsed trees
/// across files. This budget is independent of the per-file admission ceiling.
pub(crate) const YAML_WORKFLOW_BUDGET_ERROR: &str = "YAML_WORKFLOW_EVENT_BUDGET_EXCEEDED";

pub(crate) fn parse_yaml_with_workflow_budget(
    content: &str,
    limits: &ResourceLimits,
    remaining: &mut usize,
) -> YamlParseReport {
    parse_yaml_profile(content, limits, false, remaining)
}

fn parse_yaml_profile(
    content: &str,
    limits: &ResourceLimits,
    reject_tags: bool,
    remaining: &mut usize,
) -> YamlParseReport {
    let defaults = ResourceLimits::default();
    if content.len() as u64 > limits.max_file_bytes.min(defaults.max_file_bytes) {
        return YamlParseReport {
            root: None,
            status: ParserStatus::LimitExceeded,
            duplicate_keys: false,
            explicit_tags: false,
            unsupported_features: Vec::new(),
            error_code: Some("YAML_BYTE_LIMIT_EXCEEDED".to_string()),
        };
    }
    if content.lines().count() > limits.max_logical_lines.min(defaults.max_logical_lines) {
        return YamlParseReport {
            root: None,
            status: ParserStatus::LimitExceeded,
            duplicate_keys: false,
            explicit_tags: false,
            unsupported_features: Vec::new(),
            error_code: Some("YAML_LINE_LIMIT_EXCEEDED".to_string()),
        };
    }

    let mut parser = Parser::new_from_str(content);
    let mut stack: Vec<Frame> = Vec::new();
    let mut root: Option<LocatedNode> = None;
    let mut duplicate_keys = false;
    let mut explicit_tags = false;
    let mut unsupported: HashSet<String> = HashSet::new();
    let mut anchor_alias_count: usize = 0;
    let mut doc_count: usize = 0;
    let mut events = 0usize;
    let max_depth = limits.max_nesting_depth.min(defaults.max_nesting_depth);
    let max_aliases = limits.max_yaml_aliases.min(defaults.max_yaml_aliases);

    loop {
        if events >= MAX_YAML_EVENTS {
            return YamlParseReport {
                root: None,
                status: ParserStatus::LimitExceeded,
                duplicate_keys,
                explicit_tags,
                unsupported_features: sorted_vec(unsupported),
                error_code: Some("YAML_EVENT_LIMIT_EXCEEDED".to_string()),
            };
        }
        if *remaining == 0 {
            return YamlParseReport {
                root: None,
                status: ParserStatus::LimitExceeded,
                duplicate_keys,
                explicit_tags,
                unsupported_features: sorted_vec(unsupported),
                error_code: Some(YAML_WORKFLOW_BUDGET_ERROR.to_string()),
            };
        }
        let (ev, mark) = match parser.next_token() {
            Ok(pair) => pair,
            Err(_) => {
                return YamlParseReport {
                    root: None,
                    status: ParserStatus::Failed,
                    duplicate_keys,
                    explicit_tags,
                    unsupported_features: sorted_vec(unsupported),
                    error_code: Some("YAML_SYNTAX_ERROR".to_string()),
                };
            }
        };

        events += 1;
        *remaining -= 1;
        let line = mark.line().max(1) as u64;

        match ev {
            Event::StreamStart | Event::Nothing => {}
            Event::StreamEnd => break,
            Event::DocumentStart => {
                doc_count += 1;
                if doc_count > 1 {
                    unsupported.insert("multiple_yaml_documents".to_string());
                    return YamlParseReport {
                        root: None,
                        status: ParserStatus::Unsupported,
                        duplicate_keys,
                        explicit_tags,
                        unsupported_features: sorted_vec(unsupported),
                        error_code: Some("YAML_MULTI_DOCUMENT_UNSUPPORTED".to_string()),
                    };
                }
            }
            Event::DocumentEnd => {}
            Event::Alias(_) => {
                anchor_alias_count += 1;
                if anchor_alias_count > max_aliases {
                    return YamlParseReport {
                        root: None,
                        status: ParserStatus::LimitExceeded,
                        duplicate_keys,
                        explicit_tags,
                        unsupported_features: sorted_vec(unsupported),
                        error_code: Some("YAML_ALIAS_LIMIT_EXCEEDED".to_string()),
                    };
                }
                unsupported.insert("yaml_alias".to_string());
                let node = LocatedNode {
                    line,
                    node: YamlNode::Null,
                };
                if let Err(code) = attach_node(node, &mut stack, &mut root, &mut duplicate_keys) {
                    return YamlParseReport {
                        root: None,
                        status: ParserStatus::Unsupported,
                        duplicate_keys,
                        explicit_tags,
                        unsupported_features: sorted_vec(unsupported),
                        error_code: Some(code),
                    };
                }
            }
            Event::SequenceStart(anchor_id, tag) => {
                if tag.is_some() {
                    explicit_tags = true;
                    if reject_tags {
                        unsupported.insert("yaml_explicit_tag".to_string());
                    }
                }
                if anchor_id != 0 {
                    anchor_alias_count += 1;
                    if anchor_alias_count > max_aliases {
                        return YamlParseReport {
                            root: None,
                            status: ParserStatus::LimitExceeded,
                            duplicate_keys,
                            explicit_tags,
                            unsupported_features: sorted_vec(unsupported),
                            error_code: Some("YAML_ALIAS_LIMIT_EXCEEDED".to_string()),
                        };
                    }
                    unsupported.insert("yaml_anchor".to_string());
                }
                if stack.len() + 1 > max_depth {
                    return YamlParseReport {
                        root: None,
                        status: ParserStatus::LimitExceeded,
                        duplicate_keys,
                        explicit_tags,
                        unsupported_features: sorted_vec(unsupported),
                        error_code: Some("YAML_DEPTH_LIMIT_EXCEEDED".to_string()),
                    };
                }
                stack.push(Frame::Seq {
                    line,
                    items: Vec::new(),
                });
            }
            Event::SequenceEnd => {
                let Some(Frame::Seq {
                    line: start_line,
                    items,
                }) = stack.pop()
                else {
                    return YamlParseReport {
                        root: None,
                        status: ParserStatus::Failed,
                        duplicate_keys,
                        explicit_tags,
                        unsupported_features: sorted_vec(unsupported),
                        error_code: Some("YAML_STATE_ERROR".to_string()),
                    };
                };
                let node = LocatedNode {
                    line: start_line,
                    node: YamlNode::Seq(items),
                };
                if let Err(code) = attach_node(node, &mut stack, &mut root, &mut duplicate_keys) {
                    return YamlParseReport {
                        root: None,
                        status: ParserStatus::Unsupported,
                        duplicate_keys,
                        explicit_tags,
                        unsupported_features: sorted_vec(unsupported),
                        error_code: Some(code),
                    };
                }
            }
            Event::MappingStart(anchor_id, tag) => {
                if tag.is_some() {
                    explicit_tags = true;
                    if reject_tags {
                        unsupported.insert("yaml_explicit_tag".to_string());
                    }
                }
                if anchor_id != 0 {
                    anchor_alias_count += 1;
                    if anchor_alias_count > max_aliases {
                        return YamlParseReport {
                            root: None,
                            status: ParserStatus::LimitExceeded,
                            duplicate_keys,
                            explicit_tags,
                            unsupported_features: sorted_vec(unsupported),
                            error_code: Some("YAML_ALIAS_LIMIT_EXCEEDED".to_string()),
                        };
                    }
                    unsupported.insert("yaml_anchor".to_string());
                }
                if stack.len() + 1 > max_depth {
                    return YamlParseReport {
                        root: None,
                        status: ParserStatus::LimitExceeded,
                        duplicate_keys,
                        explicit_tags,
                        unsupported_features: sorted_vec(unsupported),
                        error_code: Some("YAML_DEPTH_LIMIT_EXCEEDED".to_string()),
                    };
                }
                stack.push(Frame::Map {
                    line,
                    entries: Vec::new(),
                    seen_keys: HashSet::new(),
                    pending_key: None,
                });
            }
            Event::MappingEnd => {
                let Some(Frame::Map {
                    line: start_line,
                    entries,
                    ..
                }) = stack.pop()
                else {
                    return YamlParseReport {
                        root: None,
                        status: ParserStatus::Failed,
                        duplicate_keys,
                        explicit_tags,
                        unsupported_features: sorted_vec(unsupported),
                        error_code: Some("YAML_STATE_ERROR".to_string()),
                    };
                };
                let node = LocatedNode {
                    line: start_line,
                    node: YamlNode::Map(entries),
                };
                if let Err(code) = attach_node(node, &mut stack, &mut root, &mut duplicate_keys) {
                    return YamlParseReport {
                        root: None,
                        status: ParserStatus::Unsupported,
                        duplicate_keys,
                        explicit_tags,
                        unsupported_features: sorted_vec(unsupported),
                        error_code: Some(code),
                    };
                }
            }
            Event::Scalar(val, style, anchor_id, tag) => {
                if tag.is_some() {
                    explicit_tags = true;
                    if reject_tags {
                        unsupported.insert("yaml_explicit_tag".to_string());
                    }
                }
                if anchor_id != 0 {
                    anchor_alias_count += 1;
                    if anchor_alias_count > max_aliases {
                        return YamlParseReport {
                            root: None,
                            status: ParserStatus::LimitExceeded,
                            duplicate_keys,
                            explicit_tags,
                            unsupported_features: sorted_vec(unsupported),
                            error_code: Some("YAML_ALIAS_LIMIT_EXCEEDED".to_string()),
                        };
                    }
                    unsupported.insert("yaml_anchor".to_string());
                }

                // If we are inside a Map awaiting a key, consume scalar as key
                if let Some(Frame::Map {
                    pending_key,
                    seen_keys,
                    ..
                }) = stack.last_mut()
                {
                    if pending_key.is_none() {
                        if val == "<<" {
                            unsupported.insert("yaml_merge_key".to_string());
                        }
                        if !seen_keys.insert(val.clone()) {
                            duplicate_keys = true;
                        }
                        *pending_key = Some(val);
                        continue;
                    }
                }

                let scalar_node = LocatedNode {
                    line,
                    node: parse_yaml12_scalar(&val, style),
                };
                if let Err(code) =
                    attach_node(scalar_node, &mut stack, &mut root, &mut duplicate_keys)
                {
                    return YamlParseReport {
                        root: None,
                        status: ParserStatus::Unsupported,
                        duplicate_keys,
                        explicit_tags,
                        unsupported_features: sorted_vec(unsupported),
                        error_code: Some(code),
                    };
                }
            }
        }
    }

    if duplicate_keys {
        return YamlParseReport {
            root,
            status: ParserStatus::Failed,
            duplicate_keys: true,
            explicit_tags,
            unsupported_features: sorted_vec(unsupported),
            error_code: Some("YAML_DUPLICATE_KEY".to_string()),
        };
    }

    if !unsupported.is_empty() {
        return YamlParseReport {
            root,
            status: ParserStatus::Unsupported,
            duplicate_keys: false,
            explicit_tags,
            unsupported_features: sorted_vec(unsupported),
            error_code: Some("YAML_UNSUPPORTED_FEATURE".to_string()),
        };
    }

    YamlParseReport {
        root,
        status: ParserStatus::Success,
        duplicate_keys: false,
        explicit_tags,
        unsupported_features: Vec::new(),
        error_code: None,
    }
}

fn attach_node(
    node: LocatedNode,
    stack: &mut [Frame],
    root: &mut Option<LocatedNode>,
    _duplicate_keys: &mut bool,
) -> Result<(), String> {
    match stack.last_mut() {
        None => {
            *root = Some(node);
            Ok(())
        }
        Some(Frame::Seq { items, .. }) => {
            items.push(node);
            Ok(())
        }
        Some(Frame::Map {
            entries,
            pending_key,
            ..
        }) => {
            if let Some(key) = pending_key.take() {
                entries.push((key, node));
                Ok(())
            } else {
                Err("YAML_NON_SCALAR_KEY_UNSUPPORTED".to_string())
            }
        }
    }
}

fn parse_yaml12_scalar(val: &str, style: TScalarStyle) -> YamlNode {
    if style != TScalarStyle::Plain {
        return YamlNode::Str(val.to_string());
    }
    match val {
        "" | "null" | "Null" | "NULL" | "~" => YamlNode::Null,
        "true" | "True" | "TRUE" => YamlNode::Bool(true),
        "false" | "False" | "FALSE" => YamlNode::Bool(false),
        _ => {
            if let Ok(i) = val.parse::<i64>() {
                YamlNode::Int(i)
            } else {
                YamlNode::Str(val.to_string())
            }
        }
    }
}

fn sorted_vec(set: HashSet<String>) -> Vec<String> {
    let mut v: Vec<String> = set.into_iter().collect();
    v.sort();
    v
}

#[cfg(test)]
mod resource_ceiling_tests {
    use super::*;

    fn sequence(n: usize) -> String {
        format!("[{}]", vec!["0"; n].join(","))
    }

    #[test]
    fn exact_event_ceiling_and_no_partial_tree() {
        // A single explicit flow sequence has six boundary events in addition
        // to its scalar events: stream/document/sequence start and end.
        let limits = ResourceLimits::default();
        let at = sequence(MAX_YAML_EVENTS - 6);
        let result = parse_yaml_bounded(&at, &limits);
        assert_eq!(result.status, ParserStatus::Success);
        assert_eq!(
            result.root.unwrap().node.as_seq().unwrap().len(),
            MAX_YAML_EVENTS - 6
        );
        let beyond = sequence(MAX_YAML_EVENTS - 5);
        for result in [
            parse_yaml_bounded(&beyond, &limits),
            parse_yaml_without_tags(&beyond, &limits),
        ] {
            assert_eq!(result.status, ParserStatus::LimitExceeded);
            assert!(result.root.is_none());
            assert_eq!(
                result.error_code.as_deref(),
                Some("YAML_EVENT_LIMIT_EXCEEDED")
            );
        }
    }

    #[test]
    fn shared_workflow_budget_is_consumed_across_parse_calls() {
        let limits = ResourceLimits::default();
        let text = sequence(3); // 9 events including boundaries.
        let mut exact = 18;
        for expected in [9, 0] {
            let result = parse_yaml_with_workflow_budget(&text, &limits, &mut exact);
            assert_eq!(result.status, ParserStatus::Success);
            assert_eq!(exact, expected);
        }
        let result = parse_yaml_with_workflow_budget(&text, &limits, &mut exact);
        assert_eq!(result.status, ParserStatus::LimitExceeded);
        assert!(result.root.is_none());
        assert_eq!(
            result.error_code.as_deref(),
            Some(YAML_WORKFLOW_BUDGET_ERROR)
        );

        let mut partial = 12;
        let first = parse_yaml_with_workflow_budget(&text, &limits, &mut partial);
        assert_eq!(first.status, ParserStatus::Success);
        assert_eq!(partial, 3);
        let second = parse_yaml_with_workflow_budget(&text, &limits, &mut partial);
        assert_eq!(second.status, ParserStatus::LimitExceeded);
        assert!(second.root.is_none());
        assert_eq!(
            second.error_code.as_deref(),
            Some(YAML_WORKFLOW_BUDGET_ERROR)
        );
        assert_eq!(partial, 0);
    }

    #[test]
    fn direct_parser_bounds_cannot_be_raised_by_caller() {
        let limits = ResourceLimits {
            max_file_bytes: u64::MAX,
            max_logical_lines: usize::MAX,
            max_nesting_depth: usize::MAX,
            max_yaml_aliases: usize::MAX,
            ..ResourceLimits::default()
        };
        let oversized = "x".repeat(ResourceLimits::default().max_file_bytes as usize + 1);
        let result = parse_yaml_bounded(&oversized, &limits);
        assert_eq!(result.status, ParserStatus::LimitExceeded);
        assert!(result.root.is_none());
        assert_eq!(
            result.error_code.as_deref(),
            Some("YAML_BYTE_LIMIT_EXCEEDED")
        );

        let deep = format!("{}0{}", "[".repeat(33), "]".repeat(33));
        let result = parse_yaml_bounded(&deep, &limits);
        assert_eq!(result.status, ParserStatus::LimitExceeded);
        assert!(result.root.is_none());
        assert_eq!(
            result.error_code.as_deref(),
            Some("YAML_DEPTH_LIMIT_EXCEEDED")
        );

        let aliases = format!("[&x 0,{}]", vec!["*x"; 50].join(","));
        let result = parse_yaml_bounded(&aliases, &limits);
        assert_eq!(result.status, ParserStatus::LimitExceeded);
        assert!(result.root.is_none());
        assert_eq!(
            result.error_code.as_deref(),
            Some("YAML_ALIAS_LIMIT_EXCEEDED")
        );

        let lowered = ResourceLimits {
            max_file_bytes: 2,
            ..ResourceLimits::default()
        };
        assert_eq!(
            parse_yaml_bounded("abc", &lowered).status,
            ParserStatus::LimitExceeded
        );
    }
}
