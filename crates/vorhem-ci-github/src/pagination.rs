use crate::model::{CiError, GITHUB_API_ORIGIN};

/// Parses an RFC 8288 HTTP `Link` header and extracts at most one `rel="next"` URL.
/// Fails closed on malformed Link headers or duplicate `rel="next"` directives.
pub fn parse_next_link(link_header: Option<&str>) -> Result<Option<String>, CiError> {
    let Some(raw) = link_header else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let mut next_url: Option<String> = None;
    for part in split_link_entries(trimmed)? {
        let entry = part.trim();
        if entry.is_empty() {
            return Err(CiError::PaginationError);
        }
        let rest = entry.strip_prefix('<').ok_or(CiError::PaginationError)?;
        let (url, params) = rest.split_once('>').ok_or(CiError::PaginationError)?;
        if url.is_empty()
            || url
                .bytes()
                .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'<' | b'>' | b'"' | b'\\'))
        {
            return Err(CiError::PaginationError);
        }
        if !params.trim_start().starts_with(';') {
            return Err(CiError::PaginationError);
        }
        let mut is_next = false;
        let mut saw_rel = false;
        for param in params.split(';').skip(1) {
            let param = param.trim();
            if param.is_empty() {
                continue;
            }
            let (k, v) = param.split_once('=').ok_or(CiError::PaginationError)?;
            if k.trim().eq_ignore_ascii_case("rel") {
                if saw_rel {
                    return Err(CiError::PaginationError);
                }
                saw_rel = true;
                let v = v.trim();
                let unquoted = v
                    .strip_prefix('"')
                    .and_then(|s| s.strip_suffix('"'))
                    .unwrap_or(v);
                let next_count = unquoted
                    .split_ascii_whitespace()
                    .filter(|tok| *tok == "next")
                    .count();
                if next_count > 1 {
                    return Err(CiError::PaginationError);
                }
                is_next = next_count == 1;
            }
        }
        if !saw_rel {
            return Err(CiError::PaginationError);
        }
        if is_next {
            if next_url.is_some() {
                return Err(CiError::PaginationError);
            }
            next_url = Some(url.to_owned());
        }
    }
    Ok(next_url)
}

fn split_link_entries(input: &str) -> Result<Vec<&str>, CiError> {
    let mut out = Vec::new();
    let mut in_angle = false;
    let mut in_quotes = false;
    let mut start = 0usize;
    for (idx, ch) in input.char_indices() {
        match ch {
            '<' if !in_quotes => {
                if in_angle {
                    return Err(CiError::PaginationError);
                }
                in_angle = true;
            }
            '>' if !in_quotes => {
                if !in_angle {
                    return Err(CiError::PaginationError);
                }
                in_angle = false;
            }
            '"' if !in_angle => {
                in_quotes = !in_quotes;
            }
            ',' if !in_angle && !in_quotes => {
                out.push(&input[start..idx]);
                start = idx + 1;
            }
            _ => {}
        }
    }
    if in_angle || in_quotes {
        return Err(CiError::PaginationError);
    }
    out.push(&input[start..]);
    Ok(out)
}

/// Validates that a `rel="next"` URL stays strictly on the official GitHub API
/// origin, targets the exact expected repository and endpoint suffix, and
/// advances the `page` parameter strictly to `expected_next_page`.
pub fn validate_next_page_url(
    url: &str,
    canonical_full_name: &str,
    repo_id: u64,
    expected_suffix: &str,
    expected_next_page: usize,
    expected_head_sha: Option<&str>,
) -> Result<(), CiError> {
    validate_next_page_url_with_page_size(
        url,
        canonical_full_name,
        repo_id,
        expected_suffix,
        expected_next_page,
        expected_head_sha,
        None,
    )
}

/// The live collector binds the page size as well as the page number, since
/// changing or dropping it changes the offset on GitHub.
pub(crate) fn validate_next_page_url_with_page_size(
    url: &str,
    canonical_full_name: &str,
    repo_id: u64,
    expected_suffix: &str,
    expected_next_page: usize,
    expected_head_sha: Option<&str>,
    expected_per_page: Option<usize>,
) -> Result<(), CiError> {
    let after_origin = url
        .strip_prefix(GITHUB_API_ORIGIN)
        .ok_or(CiError::PaginationError)?;
    if !after_origin.starts_with('/') || after_origin.contains('#') || after_origin.contains('@') {
        return Err(CiError::PaginationError);
    }
    let (path, query) = after_origin
        .split_once('?')
        .ok_or(CiError::PaginationError)?;
    if path.contains("..") || path.contains("//") || path.contains('\\') || path.contains('%') {
        return Err(CiError::PaginationError);
    }

    let by_name = format!("/repos/{canonical_full_name}{expected_suffix}");
    let by_id = format!("/repositories/{repo_id}{expected_suffix}");
    if !path.eq_ignore_ascii_case(&by_name) && path != by_id {
        return Err(CiError::PaginationError);
    }

    let mut page_val: Option<usize> = None;
    let mut sha_val: Option<&str> = None;
    let mut per_page_val: Option<usize> = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            return Err(CiError::PaginationError);
        }
        let (k, v) = pair.split_once('=').ok_or(CiError::PaginationError)?;
        match k {
            "page" => {
                if page_val.is_some() {
                    return Err(CiError::PaginationError);
                }
                let parsed = v.parse::<usize>().map_err(|_| CiError::PaginationError)?;
                page_val = Some(parsed);
            }
            "per_page" => {
                let parsed = v.parse::<usize>().map_err(|_| CiError::PaginationError)?;
                if parsed == 0 || parsed > 100 || per_page_val.is_some() {
                    return Err(CiError::PaginationError);
                }
                per_page_val = Some(parsed);
            }
            "head_sha" => {
                if sha_val.is_some() {
                    return Err(CiError::PaginationError);
                }
                sha_val = Some(v);
            }
            _ => {
                // Reject unexpected query parameters in pagination links.
                return Err(CiError::PaginationError);
            }
        }
    }

    if page_val != Some(expected_next_page) {
        return Err(CiError::PaginationError);
    }
    if sha_val != expected_head_sha || expected_per_page.is_some_and(|n| per_page_val != Some(n)) {
        return Err(CiError::PaginationError);
    }
    Ok(())
}

/// Validates that any API URL issued directly by the adapter stays strictly on
/// the official `https://api.github.com` origin with safe ASCII characters.
pub fn validate_official_github_url(url: &str) -> Result<(), CiError> {
    let rest = url
        .strip_prefix(GITHUB_API_ORIGIN)
        .ok_or(CiError::ApiProtocolViolation)?;
    if !rest.starts_with('/')
        || rest.contains('#')
        || rest.contains('@')
        || rest.contains("..")
        || rest
            .bytes()
            .any(|b| b <= 0x20 || b >= 0x7f || matches!(b, b'"' | b'\\' | b'\''))
    {
        return Err(CiError::ApiProtocolViolation);
    }
    Ok(())
}
