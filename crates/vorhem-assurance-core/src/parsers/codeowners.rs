#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodeownersParseSummary {
    pub total_lines: usize,
    pub valid_entries: usize,
    pub invalid_entries: usize,
    pub valid_line_numbers: Vec<u64>,
    pub invalid_line_numbers: Vec<u64>,
}

fn is_valid_owner_token(token: &str) -> bool {
    if let Some(rest) = token.strip_prefix('@') {
        if rest.is_empty() || rest.contains(char::is_whitespace) {
            return false;
        }
        if let Some((org, team)) = rest.split_once('/') {
            !org.is_empty() && !team.is_empty() && !team.contains('/')
        } else {
            true
        }
    } else if let Some((local, domain)) = token.split_once('@') {
        !local.is_empty()
            && domain.contains('.')
            && !domain.starts_with('.')
            && !domain.ends_with('.')
    } else {
        false
    }
}

/// Bounded line-oriented CODEOWNERS parser.
/// Retains only entry counts and line numbers; never stores raw owner tokens or line contents.
pub fn parse_codeowners(content: &str) -> CodeownersParseSummary {
    let mut total_lines = 0usize;
    let mut valid_entries = 0usize;
    let mut invalid_entries = 0usize;
    let mut valid_line_numbers = Vec::new();
    let mut invalid_line_numbers = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        total_lines += 1;
        let line_no = (idx + 1) as u64;
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // Split off inline comment only when preceded by whitespace and not escaped.
        let effective = strip_unquoted_inline_comment(trimmed);
        let tokens: Vec<&str> = effective.split_whitespace().collect();
        if tokens.is_empty() {
            continue;
        }

        let pattern = tokens[0];
        let owners = &tokens[1..];

        let pattern_ok = !pattern.is_empty()
            && !pattern.starts_with('#')
            && !pattern.starts_with('!')
            && !pattern.starts_with("\\#")
            && !(pattern.contains('[') && pattern.contains(']'))
            && !pattern.contains('\0');
        let owners_ok = !owners.is_empty() && owners.iter().all(|o| is_valid_owner_token(o));

        if pattern_ok && owners_ok {
            valid_entries += 1;
            valid_line_numbers.push(line_no);
        } else {
            invalid_entries += 1;
            invalid_line_numbers.push(line_no);
        }
    }

    CodeownersParseSummary {
        total_lines,
        valid_entries,
        invalid_entries,
        valid_line_numbers,
        invalid_line_numbers,
    }
}

fn strip_unquoted_inline_comment(line: &str) -> &str {
    let bytes = line.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'#' && i > 0 && bytes[i - 1].is_ascii_whitespace() {
            return line[..i].trim_end();
        }
    }
    line
}
