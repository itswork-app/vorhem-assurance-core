use super::dockerfile::{
    join_continuations, parse_dockerfile, split_instruction, EffectiveUserClass,
};
use crate::model::ResourceLimits;

#[derive(Default)]
pub(crate) struct Signals {
    pub latest: bool,
    pub piped_shell: bool,
    pub missing_non_root: bool,
    pub uncertain: bool,
}
impl Signals {
    pub fn violated(&self) -> bool {
        self.latest || self.piped_shell || self.missing_non_root
    }
}

// A literal non-latest tag satisfies the existing avoid-latest policy, not
// immutable-image verification. An omitted registry tag is implicitly latest.
fn latest_image(image: &str) -> Option<bool> {
    if image == "scratch" {
        return Some(false);
    }
    if image.contains('$') || image.contains('\\') || !image.is_ascii() {
        return None;
    }
    let (name_tag, digest) = match image.split_once('@') {
        None => (image, None),
        Some((a, b)) => (a, Some(b)),
    };
    if name_tag.is_empty() || name_tag.contains("//") {
        return None;
    }
    let last = name_tag.rsplit('/').next()?;
    let (name, tag) = last
        .split_once(':')
        .map_or((last, None), |(a, b)| (a, Some(b)));
    let name_component = |s: &str| {
        let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        !s.is_empty()
            && s.bytes().next().is_some_and(alnum)
            && s.bytes().last().is_some_and(alnum)
            && s.bytes()
                .all(|b| alnum(b) || matches!(b, b'_' | b'-' | b'.'))
            && !s.contains("..")
            && !s.contains("._")
            && !s.contains("_.")
    };
    let tag_ok = |s: &str| {
        !s.is_empty()
            && s.len() <= 128
            && s.bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    };
    if !name_component(name) || tag.is_some_and(|v| !tag_ok(v)) {
        return None;
    }
    let parts: Vec<_> = name_tag.split('/').collect();
    for (i, part) in parts[..parts.len() - 1].iter().enumerate() {
        if i == 0 {
            if let Some((host, port)) = part.split_once(':') {
                if !name_component(host)
                    || port.parse::<u16>().ok().filter(|p| *p > 0).is_none()
                    || !port.bytes().all(|b| b.is_ascii_digit())
                {
                    return None;
                }
                continue;
            }
        }
        if !name_component(part) {
            return None;
        }
    }
    if let Some(d) = digest {
        let hash = d.strip_prefix("sha256:")?;
        if hash.len() != 64
            || !hash
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return None;
        }
        return Some(false);
    }
    Some(tag.is_none() || tag.is_some_and(|v| v == "latest"))
}

#[derive(Debug)]
enum Token {
    Word(String),
    Pipe,
    Boundary,
    Newline,
}

// No shell execution, expansion, or command substitutions. Lex simple
// literal words and simple command-list/pipeline operators only.
fn lex_shell(s: &str) -> Option<Vec<Token>> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut started = false;
    let mut chars = s.chars().peekable();
    let mut quote = None;
    let flush = |out: &mut Vec<Token>, word: &mut String, started: &mut bool| {
        if *started {
            out.push(Token::Word(std::mem::take(word)));
            *started = false;
        }
    };
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            } else if q == '"' && (c == '`' || c == '$') {
                return None;
            } else if q == '"' && c == '\\' {
                let escaped = chars.next()?;
                if escaped != '\n' {
                    if !matches!(escaped, '"' | '\\' | '$' | '`') {
                        word.push('\\');
                    }
                    word.push(escaped);
                }
            } else {
                word.push(c);
            }
            continue;
        }
        match c {
            '\'' | '"' => {
                quote = Some(c);
                started = true;
            }
            '\\' => {
                let escaped = chars.next()?;
                // Shell backslash-newline is removed, including mid-word.
                if escaped != '\n' {
                    word.push(escaped);
                    started = true;
                }
            }
            '#' if !started => {
                // A comment consumes only its physical line.
                while chars.peek().is_some_and(|c| *c != '\n') {
                    chars.next();
                }
            }
            ' ' | '\t' => flush(&mut out, &mut word, &mut started),
            '\n' => {
                flush(&mut out, &mut word, &mut started);
                if matches!(out.last(), Some(Token::Word(_))) {
                    out.push(Token::Newline);
                }
            }
            '|' | '&' | ';' => {
                flush(&mut out, &mut word, &mut started);
                if c == '|' && chars.peek() != Some(&'|') {
                    out.push(Token::Pipe);
                } else if c == ';' {
                    out.push(Token::Boundary);
                } else if chars.peek() == Some(&c) {
                    chars.next();
                    out.push(Token::Boundary);
                } else {
                    return None;
                }
            }
            '`' | '$' | '(' | ')' | '<' | '>' | '{' | '}' => return None,
            c if c.is_control() => return None,
            _ => {
                word.push(c);
                started = true;
            }
        }
    }
    if quote.is_some() {
        return None;
    }
    flush(&mut out, &mut word, &mut started);
    if matches!(out.last(), Some(Token::Newline)) {
        out.pop();
    }
    Some(out)
}

fn basename(s: &str) -> &str {
    s.rsplit('/').next().unwrap_or(s)
}
fn shell(s: &str) -> bool {
    matches!(basename(s), "sh" | "bash" | "dash" | "ash" | "zsh" | "ksh")
}
fn pipe_signal(s: &str) -> Option<bool> {
    let tokens = lex_shell(s)?;
    if tokens.is_empty() || matches!(tokens.last(), Some(Token::Boundary)) {
        return None;
    }
    let mut commands = Vec::<Vec<String>>::new();
    let mut cmd = Vec::new();
    let mut found = false;
    let mut unknown = false;
    let eval_pipeline = |commands: &[Vec<String>]| -> (bool, bool) {
        let mut fetch = false;
        let mut bad = false;
        let mut uncertain = false;
        for cmd in commands {
            if cmd.is_empty() {
                uncertain = true;
                continue;
            }
            let name = basename(&cmd[0]);
            if matches!(name, "curl" | "wget") {
                fetch = true;
            } else if shell(name) && fetch {
                bad = true;
            }
            if matches!(
                name,
                "!" | "if"
                    | "then"
                    | "else"
                    | "fi"
                    | "case"
                    | "for"
                    | "while"
                    | "until"
                    | "do"
                    | "done"
                    | "eval"
                    | "exec"
                    | "env"
                    | "sudo"
                    | "command"
                    | "time"
                    | "xargs"
                    | "busybox"
            ) || cmd[0].contains('=')
                || (shell(name)
                    && cmd
                        .iter()
                        .skip(1)
                        .any(|a| a.starts_with('-') && a.contains('c')))
            {
                uncertain = true;
            }
        }
        (bad, uncertain)
    };
    for token in tokens {
        match token {
            Token::Word(w) => cmd.push(w),
            Token::Pipe => {
                if cmd.is_empty() {
                    return None;
                }
                commands.push(std::mem::take(&mut cmd));
            }
            Token::Boundary | Token::Newline => {
                if cmd.is_empty() {
                    return None;
                }
                commands.push(std::mem::take(&mut cmd));
                let (bad, unk) = eval_pipeline(&commands);
                found |= bad;
                unknown |= unk;
                commands.clear();
            }
        }
    }
    if !cmd.is_empty() {
        commands.push(cmd);
    } else if !commands.is_empty() {
        return None;
    }
    let (bad, unk) = eval_pipeline(&commands);
    found |= bad;
    unknown |= unk;
    if found {
        Some(true)
    } else if unknown {
        None
    } else {
        Some(false)
    }
}

fn run_signal(rest: &str) -> Option<bool> {
    if rest.starts_with("--") {
        return None;
    }
    if rest.starts_with('[') {
        let args: Vec<String> = serde_json::from_str(rest).ok()?;
        let first = args.first()?;
        if shell(first) {
            if args.len() == 3 && args[1] == "-c" {
                return pipe_signal(&args[2]);
            }
            return None;
        }
        if matches!(basename(first), "env" | "sudo" | "busybox") {
            return None;
        }
        Some(false)
    } else {
        pipe_signal(rest)
    }
}

pub(crate) fn inspect(content: &str, limits: &ResourceLimits) -> Signals {
    let mut result = Signals::default();
    if content.lines().count() > limits.max_logical_lines {
        result.uncertain = true;
        return result;
    }
    let parsed = parse_dockerfile(content);
    if !parsed.parse_ok || parsed.stages.is_empty() {
        result.uncertain = true;
        return result;
    }
    match parsed.stages.last().unwrap().effective_user_class {
        EffectiveUserClass::Missing | EffectiveUserClass::Root => result.missing_non_root = true,
        EffectiveUserClass::Variable | EffectiveUserClass::Unresolved => result.uncertain = true,
        EffectiveUserClass::NonRoot => {}
    }
    for stage in parsed.stages {
        if stage.base_stage_ref.is_some() {
            continue;
        }
        match latest_image(&stage.base_image) {
            Some(v) => result.latest |= v,
            None => result.uncertain = true,
        }
    }
    let Some(lines) = join_continuations(content) else {
        result.uncertain = true;
        return result;
    };
    let custom_shell = lines.iter().any(|(_, line)| {
        split_instruction(line.trim()).is_some_and(|(kw, _)| kw.eq_ignore_ascii_case("SHELL"))
    });
    for (_, line) in lines {
        let Some((kw, rest)) = split_instruction(line.trim()) else {
            continue;
        };
        match kw.to_ascii_uppercase().as_str() {
            "RUN" if custom_shell => result.uncertain = true,
            "RUN" => match run_signal(rest.trim()) {
                Some(v) => result.piped_shell |= v,
                None => result.uncertain = true,
            },
            "SHELL" | "ONBUILD" => result.uncertain = true,
            "FROM" | "USER" | "ARG" | "ENV" | "LABEL" | "MAINTAINER" | "EXPOSE" | "ADD"
            | "COPY" | "CMD" | "ENTRYPOINT" | "VOLUME" | "WORKDIR" | "STOPSIGNAL"
            | "HEALTHCHECK" => {}
            _ => result.uncertain = true,
        }
    }
    result
}
