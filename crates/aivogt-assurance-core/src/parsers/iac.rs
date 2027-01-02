use super::yaml_safe::{parse_yaml_without_tags, YamlNode};
use crate::model::{ParserStatus, ResourceLimits};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Format {
    Compose,
    Kubernetes,
    Terraform,
    Vercel,
}

pub(crate) fn manifest_format(path: &str) -> Option<Format> {
    let name = path.rsplit('/').next().unwrap_or(path);
    if name == "vercel.json" {
        return Some(Format::Vercel);
    }
    if let Some(stem) = name
        .strip_suffix(".yaml")
        .or_else(|| name.strip_suffix(".yml"))
    {
        if ["compose", "docker-compose"].iter().any(|p| {
            stem == *p
                || stem
                    .strip_prefix(*p)
                    .is_some_and(|s| s.starts_with('.') && s.len() > 1)
        }) {
            return Some(Format::Compose);
        }
        if path.starts_with("k8s/") || path.starts_with("kubernetes/") {
            return Some(Format::Kubernetes);
        }
    }
    if name.ends_with(".tf") {
        return Some(Format::Terraform);
    }
    None
}

#[derive(Default)]
pub(crate) struct Signals {
    pub privileged: bool,
    pub escalation: bool,
    pub root: bool,
    pub open_cidr: bool,
    pub uncertain: bool,
}
impl Signals {
    pub fn violated(&self) -> bool {
        self.privileged || self.escalation || self.root || self.open_cidr
    }
}
fn field<'a>(node: &'a YamlNode, key: &str) -> Option<&'a YamlNode> {
    node.get(key).map(|n| &n.node)
}

fn bool_flag(node: &YamlNode, key: &str, value: &mut bool, uncertain: &mut bool) {
    if node.as_map().is_some_and(|m| {
        m.iter()
            .any(|(k, _)| k != key && k.eq_ignore_ascii_case(key))
    }) {
        *uncertain = true;
    }
    if let Some(n) = field(node, key) {
        if let Some(b) = n.as_bool() {
            *value |= b;
        } else {
            *uncertain = true;
        }
    }
}

fn compose(root: &YamlNode, r: &mut Signals) {
    if field(root, "include").is_some()
        || root.as_map().is_some_and(|m| {
            m.iter()
                .any(|(k, _)| k != "services" && k.eq_ignore_ascii_case("services"))
        })
    {
        r.uncertain = true;
    }
    let Some(services) = field(root, "services").and_then(YamlNode::as_map) else {
        r.uncertain = true;
        return;
    };
    if services.is_empty() {
        r.uncertain = true;
    }
    for (_, service) in services {
        if service.node.as_map().is_none() || field(&service.node, "extends").is_some() {
            r.uncertain = true;
            continue;
        }
        bool_flag(
            &service.node,
            "privileged",
            &mut r.privileged,
            &mut r.uncertain,
        );
    }
}

fn security_context(node: &YamlNode, container: bool, r: &mut Signals) {
    if node.as_map().is_some_and(|m| {
        m.iter()
            .any(|(k, _)| k != "securityContext" && k.eq_ignore_ascii_case("securityContext"))
    }) {
        r.uncertain = true;
    }
    let Some(ctx) = field(node, "securityContext") else {
        return;
    };
    if ctx.as_map().is_none() {
        r.uncertain = true;
        return;
    }
    if container {
        bool_flag(ctx, "privileged", &mut r.privileged, &mut r.uncertain);
        bool_flag(
            ctx,
            "allowPrivilegeEscalation",
            &mut r.escalation,
            &mut r.uncertain,
        );
    } else if field(ctx, "privileged").is_some() || field(ctx, "allowPrivilegeEscalation").is_some()
    {
        r.uncertain = true;
    }
    if ctx.as_map().is_some_and(|m| {
        m.iter()
            .any(|(k, _)| k != "runAsUser" && k.eq_ignore_ascii_case("runAsUser"))
    }) {
        r.uncertain = true;
    }
    if let Some(n) = field(ctx, "runAsUser") {
        match n.as_int() {
            Some(0) => r.root = true,
            Some(n) if n > 0 && n < i64::from(u32::MAX) => {}
            _ => r.uncertain = true,
        }
    }
}
fn nested<'a>(root: &'a YamlNode, path: &[&str]) -> Option<&'a YamlNode> {
    let mut n = root;
    for key in path {
        n = field(n, key)?;
    }
    Some(n)
}
fn kubernetes(root: &YamlNode, r: &mut Signals) {
    let kind = field(root, "kind").and_then(YamlNode::as_str);
    let api = field(root, "apiVersion").and_then(YamlNode::as_str);
    let path: &[&str] = match (api, kind) {
        (Some("v1"), Some("Pod")) => &["spec"],
        (Some("apps/v1"), Some("Deployment" | "StatefulSet" | "DaemonSet" | "ReplicaSet"))
        | (Some("batch/v1"), Some("Job")) => &["spec", "template", "spec"],
        (Some("batch/v1"), Some("CronJob")) => &["spec", "jobTemplate", "spec", "template", "spec"],
        _ => {
            r.uncertain = true;
            return;
        }
    };
    let Some(spec) = nested(root, path).filter(|n| n.as_map().is_some()) else {
        r.uncertain = true;
        return;
    };
    security_context(spec, false, r);
    for key in ["containers", "initContainers", "ephemeralContainers"] {
        if spec.as_map().is_some_and(|m| {
            m.iter()
                .any(|(k, _)| k != key && k.eq_ignore_ascii_case(key))
        }) {
            r.uncertain = true;
        }
        let Some(n) = field(spec, key) else {
            if key == "containers" {
                r.uncertain = true;
            }
            continue;
        };
        let Some(items) = n.as_seq() else {
            r.uncertain = true;
            continue;
        };
        if items.is_empty() && key == "containers" {
            r.uncertain = true;
        }
        for item in items {
            if item.node.as_map().is_none() {
                r.uncertain = true;
                continue;
            }
            if field(&item.node, "name")
                .and_then(YamlNode::as_str)
                .is_none_or(|s| s.is_empty())
            {
                r.uncertain = true;
            }
            security_context(&item.node, true, r);
        }
    }
}

// Bounded lexical HCL subset. No Terraform engine, providers, variables,
// provisioner execution, interpolation, heredocs or dynamic blocks. A complete
// literal resource body is needed for a positive declaration claim.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Tok {
    Bare(String),
    Str(String),
    Sym(char),
    Newline,
}
fn lex_hcl(s: &str) -> Option<Vec<Tok>> {
    let mut chars = s.chars().peekable();
    let mut out = Vec::new();
    while let Some(c) = chars.next() {
        match c {
            '\n' => out.push(Tok::Newline),
            c if c.is_whitespace() => {}
            '#' => {
                for c in chars.by_ref() {
                    if c == '\n' {
                        out.push(Tok::Newline);
                        break;
                    }
                }
            }
            '/' if chars.peek() == Some(&'/') => {
                chars.next();
                for c in chars.by_ref() {
                    if c == '\n' {
                        out.push(Tok::Newline);
                        break;
                    }
                }
            }
            '/' if chars.peek() == Some(&'*') => {
                chars.next();
                let mut ended = false;
                while let Some(c) = chars.next() {
                    if c == '*' && chars.peek() == Some(&'/') {
                        chars.next();
                        ended = true;
                        break;
                    }
                }
                if !ended {
                    return None;
                }
            }
            '"' => {
                let mut val = String::new();
                let mut ended = false;
                for c in chars.by_ref() {
                    if c == '"' {
                        ended = true;
                        break;
                    }
                    if matches!(c, '\\' | '$' | '%' | '\n' | '\r') {
                        return None;
                    }
                    val.push(c);
                }
                if !ended {
                    return None;
                }
                out.push(Tok::Str(val));
            }
            '{' | '}' | '[' | ']' | '=' | ',' => out.push(Tok::Sym(c)),
            c if c.is_ascii_alphanumeric() || c == '_' || c == '-' => {
                let mut val = c.to_string();
                while chars.peek().is_some_and(|c| {
                    c.is_ascii_alphanumeric() || *c == '_' || *c == '-' || *c == '.'
                }) {
                    val.push(chars.next()?);
                }
                out.push(Tok::Bare(val));
            }
            _ => return None,
        }
    }
    Some(out)
}
#[derive(Clone, Debug)]
enum Lit {
    Str(String),
    Strings(Vec<String>),
    Other,
}
#[derive(Default, Debug)]
struct Block {
    attrs: BTreeMap<String, Lit>,
    blocks: Vec<(String, Block)>,
}
struct Hcl<'a> {
    tokens: &'a [Tok],
    i: usize,
    max_depth: usize,
}
impl Hcl<'_> {
    fn next(&mut self) -> Option<Tok> {
        let t = self.tokens.get(self.i)?.clone();
        self.i += 1;
        Some(t)
    }
    fn sym(&mut self, c: char) -> Option<()> {
        (self.next()? == Tok::Sym(c)).then_some(())
    }
    fn skip_lines(&mut self) {
        while self.tokens.get(self.i) == Some(&Tok::Newline) {
            self.i += 1;
        }
    }
    fn bare(&mut self) -> Option<String> {
        if let Tok::Bare(x) = self.next()? {
            if !x.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
                || !x
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
            {
                return None;
            }
            Some(x)
        } else {
            None
        }
    }
    fn string(&mut self) -> Option<String> {
        if let Tok::Str(x) = self.next()? {
            Some(x)
        } else {
            None
        }
    }
    fn literal(&mut self) -> Option<Lit> {
        match self.next()? {
            Tok::Str(s) => Some(Lit::Str(s)),
            Tok::Bare(s)
                if matches!(s.as_str(), "true" | "false" | "null") || s.parse::<i64>().is_ok() =>
            {
                Some(Lit::Other)
            }
            Tok::Sym('[') => {
                let mut values = Vec::new();
                loop {
                    self.skip_lines();
                    if self.tokens.get(self.i) == Some(&Tok::Sym(']')) {
                        self.i += 1;
                        break;
                    }
                    values.push(self.string()?);
                    self.skip_lines();
                    match self.tokens.get(self.i) {
                        Some(Tok::Sym(',')) => self.i += 1,
                        Some(Tok::Sym(']')) => {}
                        _ => return None,
                    }
                }
                Some(Lit::Strings(values))
            }
            _ => None,
        }
    }
    fn body(&mut self, depth: usize) -> Option<Block> {
        if depth > self.max_depth.min(64) {
            return None;
        }
        self.sym('{')?;
        let multiline = self.tokens.get(self.i) == Some(&Tok::Newline);
        self.skip_lines();
        let mut b = Block::default();
        while self.tokens.get(self.i) != Some(&Tok::Sym('}')) {
            let name = self.bare()?;
            match self.tokens.get(self.i) {
                Some(Tok::Sym('=')) => {
                    self.i += 1;
                    let value = self.literal()?;
                    if b.attrs.insert(name, value).is_some() {
                        return None;
                    }
                }
                Some(Tok::Sym('{')) if multiline => {
                    let child = self.body(depth + 1)?;
                    b.blocks.push((name, child));
                }
                _ => return None,
            }
            if multiline {
                if self.tokens.get(self.i) != Some(&Tok::Newline) {
                    return None;
                }
                self.skip_lines();
            } else if self.tokens.get(self.i) != Some(&Tok::Sym('}')) {
                return None;
            }
        }
        self.sym('}')?;
        Some(b)
    }
}

fn ingress_cidrs(block: &Block, r: &mut Signals) {
    if !block.blocks.is_empty() {
        r.uncertain = true;
    }
    if let Some(v) = block.attrs.get("cidr_blocks") {
        match v {
            Lit::Strings(a) => r.open_cidr |= a.iter().any(|x| x == "0.0.0.0/0"),
            _ => r.uncertain = true,
        }
    }
}
fn terraform(s: &str, limits: &ResourceLimits, r: &mut Signals) {
    let Some(tokens) = lex_hcl(s) else {
        r.uncertain = true;
        return;
    };
    let mut p = Hcl {
        tokens: &tokens,
        i: 0,
        max_depth: limits.max_nesting_depth,
    };
    let mut resources = Vec::new();
    p.skip_lines();
    while p.i < tokens.len() {
        let item = (|| {
            if p.bare()?.as_str() != "resource" {
                return None;
            }
            let kind = p.string()?;
            p.string()?;
            Some((kind, p.body(1)?))
        })();
        let Some(item) = item else {
            r.uncertain = true;
            return;
        };
        resources.push(item);
        if p.i < tokens.len() && tokens.get(p.i) != Some(&Tok::Newline) {
            r.uncertain = true;
            return;
        }
        p.skip_lines();
    }
    if resources.is_empty() {
        r.uncertain = true;
    }
    for (kind, b) in resources {
        match kind.as_str() {
            "aws_security_group" | "aws_default_security_group" => {
                if b.attrs.contains_key("ingress")
                    || b.attrs.contains_key("egress")
                    || b.attrs.contains_key("cidr_blocks")
                {
                    r.uncertain = true;
                }
                for (key, block) in &b.blocks {
                    match key.as_str() {
                        "ingress" => ingress_cidrs(block, r),
                        "egress" => {}
                        _ => r.uncertain = true,
                    }
                }
            }
            "aws_security_group_rule" => {
                if !b.blocks.is_empty() {
                    r.uncertain = true;
                }
                match b.attrs.get("type") {
                    Some(Lit::Str(s)) if s == "ingress" => ingress_cidrs(&b, r),
                    Some(Lit::Str(s)) if s == "egress" => {}
                    _ => r.uncertain = true,
                }
            }
            "aws_vpc_security_group_ingress_rule" => {
                if !b.blocks.is_empty() {
                    r.uncertain = true;
                }
                if let Some(v) = b.attrs.get("cidr_ipv4") {
                    match v {
                        Lit::Str(s) => r.open_cidr |= s == "0.0.0.0/0",
                        _ => r.uncertain = true,
                    }
                }
            }
            "aws_vpc_security_group_egress_rule" => {
                if !b.blocks.is_empty() {
                    r.uncertain = true;
                }
            }
            _ => r.uncertain = true,
        }
    }
}

pub(crate) fn inspect(content: &str, format: Format, limits: &ResourceLimits) -> Signals {
    let mut r = Signals::default();
    if content.lines().count() > limits.max_logical_lines {
        r.uncertain = true;
        return r;
    }
    match format {
        Format::Terraform => terraform(content, limits, &mut r),
        Format::Vercel => r.uncertain = true, // No Vercel-specific signal in this rule contract.
        Format::Compose | Format::Kubernetes => {
            let parsed = parse_yaml_without_tags(content, limits);
            if parsed.status != ParserStatus::Success {
                r.uncertain = true;
                return r;
            }
            let Some(root) = parsed.root else {
                r.uncertain = true;
                return r;
            };
            if format == Format::Compose {
                compose(&root.node, &mut r);
            } else {
                kubernetes(&root.node, &mut r);
            }
        }
    }
    r
}
