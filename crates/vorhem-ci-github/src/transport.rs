use crate::{
    model::{AuthMode, CiError, CiEvidenceLimits, GITHUB_API_VERSION},
    pagination::validate_official_github_url,
};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&name.to_ascii_lowercase())
            .map(String::as_str)
    }
}

pub trait GitHubTransport {
    fn get(&self, url: &str, max_bytes: usize, deadline: Instant) -> Result<HttpResponse, CiError>;
    fn auth_mode(&self) -> AuthMode;
    fn secret_token(&self) -> Option<&str> {
        None
    }
}

/// Read-only official GitHub REST API transport backed by isolated system `curl`.
///
/// Security properties:
/// - Hardcoded official `https://api.github.com` origin enforcement.
/// - Read-only HTTP `GET` only; HTTPS only (`--proto =https`); redirects denied (`--max-redirs 0`).
/// - Child process runs with `env_clear()` + trusted caller `PATH` + `LC_ALL=C`, `--disable`, `--no-netrc`.
/// - Optional auth token is never placed in argv or on disk; passed only via stdin pipe (`-K -`).
/// - Bounded stdout byte cap and wall-clock deadline with process-group termination on Unix.
pub struct CurlTransport {
    token: Option<String>,
    curl_binary: String,
    request_timeout_secs: u64,
}

impl CurlTransport {
    pub fn public_unauthenticated(limits: &CiEvidenceLimits) -> Self {
        Self {
            token: None,
            curl_binary: "curl".to_owned(),
            request_timeout_secs: limits.request_timeout_secs,
        }
    }

    /// Reads an explicit caller-selected environment variable name for optional
    /// GitHub API authentication. Ambient `GITHUB_TOKEN` / `GH_TOKEN` are never
    /// read automatically unless explicitly requested by the caller.
    pub fn from_explicit_token_env(
        env_var_name: &str,
        limits: &CiEvidenceLimits,
    ) -> Result<Self, CiError> {
        if !is_valid_env_var_name(env_var_name) {
            return Err(CiError::InvalidTokenPolicy);
        }
        let raw = std::env::var(env_var_name).map_err(|_| CiError::InvalidTokenPolicy)?;
        if !is_safe_bearer_token(&raw) {
            return Err(CiError::InvalidTokenPolicy);
        }
        Ok(Self {
            token: Some(raw),
            curl_binary: "curl".to_owned(),
            request_timeout_secs: limits.request_timeout_secs,
        })
    }

    pub fn with_token_for_test(token: String, limits: &CiEvidenceLimits) -> Result<Self, CiError> {
        if !is_safe_bearer_token(&token) {
            return Err(CiError::InvalidTokenPolicy);
        }
        Ok(Self {
            token: Some(token),
            curl_binary: "curl".to_owned(),
            request_timeout_secs: limits.request_timeout_secs,
        })
    }

    fn build_stdin_config(&self, url: &str) -> Result<Vec<u8>, CiError> {
        validate_official_github_url(url)?;
        let mut cfg = String::new();
        cfg.push_str(&format!("url = \"{url}\"\n"));
        cfg.push_str("request = \"GET\"\n");
        cfg.push_str("header = \"Accept: application/vnd.github+json\"\n");
        cfg.push_str(&format!(
            "header = \"X-GitHub-Api-Version: {GITHUB_API_VERSION}\"\n"
        ));
        cfg.push_str("header = \"User-Agent: vorhem-ci-github/0.1.0\"\n");
        if let Some(tok) = &self.token {
            if !is_safe_bearer_token(tok) {
                return Err(CiError::InvalidTokenPolicy);
            }
            cfg.push_str(&format!("header = \"Authorization: Bearer {tok}\"\n"));
        }
        Ok(cfg.into_bytes())
    }
}

impl GitHubTransport for CurlTransport {
    fn get(&self, url: &str, max_bytes: usize, deadline: Instant) -> Result<HttpResponse, CiError> {
        let stdin_config = self.build_stdin_config(url)?;
        let now = Instant::now();
        if now >= deadline {
            return Err(CiError::Timeout);
        }
        let remaining_secs = deadline
            .saturating_duration_since(now)
            .as_secs()
            .max(1)
            .min(self.request_timeout_secs.max(1));
        let connect_secs = remaining_secs.min(10);
        // Reserve up to 64 KiB for HTTP response headers in addition to body cap.
        let total_cap = max_bytes.saturating_add(64 * 1024);

        let raw_output = run_curl_bounded(
            &self.curl_binary,
            &stdin_config,
            connect_secs,
            remaining_secs,
            total_cap,
            deadline,
        )?;
        let parsed = parse_http_response(&raw_output)?;
        if parsed.body.len() > max_bytes {
            return Err(CiError::ResponseLimitExceeded);
        }
        Ok(parsed)
    }

    fn auth_mode(&self) -> AuthMode {
        if self.token.is_some() {
            AuthMode::AuthorizedTokenEnvRedacted
        } else {
            AuthMode::UnauthenticatedPublicApi
        }
    }

    fn secret_token(&self) -> Option<&str> {
        self.token.as_deref()
    }
}

pub fn is_valid_env_var_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().enumerate().all(|(i, b)| {
            if i == 0 {
                b.is_ascii_alphabetic() || b == b'_'
            } else {
                b.is_ascii_alphanumeric() || b == b'_'
            }
        })
}

pub fn is_safe_bearer_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 512
        && token
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b'"' && b != b'\\')
}

/// Parses an HTTP/1.1 or HTTP/2 response emitted by `curl -i` (with `--max-redirs 0`).
pub fn parse_http_response(raw: &[u8]) -> Result<HttpResponse, CiError> {
    let mut slice = raw;
    loop {
        let (header_bytes, body_bytes) = split_headers_body(slice)?;
        let header_str =
            std::str::from_utf8(header_bytes).map_err(|_| CiError::ApiProtocolViolation)?;
        let mut lines = header_str.lines();
        let status_line = lines.next().ok_or(CiError::ApiProtocolViolation)?;
        let status = parse_status_line(status_line)?;

        let mut headers = BTreeMap::new();
        for line in lines {
            if line.is_empty() {
                continue;
            }
            let (name, value) = line.split_once(':').ok_or(CiError::ApiProtocolViolation)?;
            let key = name.trim().to_ascii_lowercase();
            let val = value.trim().to_owned();
            if key.is_empty() {
                return Err(CiError::ApiProtocolViolation);
            }
            headers
                .entry(key)
                .and_modify(|existing: &mut String| {
                    existing.push_str(", ");
                    existing.push_str(&val);
                })
                .or_insert(val);
        }

        // Skip interim 1xx informational blocks (e.g., HTTP/1.1 100 Continue).
        if (100..200).contains(&status) {
            slice = body_bytes;
            continue;
        }
        return Ok(HttpResponse {
            status,
            headers,
            body: body_bytes.to_vec(),
        });
    }
}

fn split_headers_body(raw: &[u8]) -> Result<(&[u8], &[u8]), CiError> {
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        return Ok((&raw[..pos], &raw[pos + 4..]));
    }
    if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
        return Ok((&raw[..pos], &raw[pos + 2..]));
    }
    Err(CiError::ApiProtocolViolation)
}

fn parse_status_line(line: &str) -> Result<u16, CiError> {
    let mut parts = line.split_ascii_whitespace();
    let proto = parts.next().ok_or(CiError::ApiProtocolViolation)?;
    if !proto.starts_with("HTTP/") {
        return Err(CiError::ApiProtocolViolation);
    }
    let code_str = parts.next().ok_or(CiError::ApiProtocolViolation)?;
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(CiError::ApiProtocolViolation);
    }
    code_str
        .parse::<u16>()
        .map_err(|_| CiError::ApiProtocolViolation)
}

#[cfg(unix)]
fn run_curl_bounded(
    curl_binary: &str,
    stdin_config: &[u8],
    connect_secs: u64,
    max_time_secs: u64,
    cap: usize,
    deadline: Instant,
) -> Result<Vec<u8>, CiError> {
    use std::io::{ErrorKind, Read, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Command, Stdio};

    fn kill_group(child: &Child) -> std::io::Result<()> {
        let pid = i32::try_from(child.id()).map_err(|_| ErrorKind::InvalidInput)?;
        if pid <= 1 {
            return Err(ErrorKind::InvalidInput.into());
        }
        // SAFETY: child is launched in its own process group (process_group(0))
        // and remains unreaped until after this group signal.
        if unsafe { libc::kill(-pid, libc::SIGKILL) } == 0 {
            return Ok(());
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ESRCH) {
            return Ok(());
        }
        Err(err)
    }

    #[cfg(target_os = "linux")]
    fn observe_exit(child: &Child) -> std::io::Result<bool> {
        loop {
            // SAFETY: zero-init siginfo_t is valid for waitid(WNOHANG | WNOWAIT).
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                libc::waitid(
                    libc::P_PID,
                    child.id() as libc::id_t,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            if rc == 0 {
                // SAFETY: si_pid is populated by waitid when an exited child exists.
                let pid = unsafe { info.si_pid() };
                return Ok(pid != 0);
            }
            let err = std::io::Error::last_os_error();
            if err.kind() != ErrorKind::Interrupted {
                return Err(err);
            }
        }
    }

    fn terminate(child: &mut Child) {
        #[cfg(target_os = "linux")]
        if observe_exit(child).is_err() {
            return;
        }
        let _ = kill_group(child);
        let _ = child.kill();
        let _ = child.wait();
    }

    #[cfg(target_os = "linux")]
    fn poll_finished(child: &mut Child) -> std::io::Result<Option<std::process::ExitStatus>> {
        if !observe_exit(child)? {
            return Ok(None);
        }
        let cleanup = kill_group(child);
        let status = child.wait()?;
        cleanup?;
        Ok(Some(status))
    }

    #[cfg(not(target_os = "linux"))]
    fn poll_finished(child: &mut Child) -> std::io::Result<Option<std::process::ExitStatus>> {
        child.try_wait()
    }

    if Instant::now() >= deadline {
        return Err(CiError::Timeout);
    }

    let mut cmd = Command::new(curl_binary);
    // Clear environment to avoid ambient proxies, tokens, or ~/.curlrc overrides.
    cmd.env_clear()
        .env(
            "PATH",
            std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin".into()),
        )
        .env("LC_ALL", "C")
        .args([
            "--disable",
            "--no-netrc",
            "--silent",
            "--show-error",
            "--include",
            "--proto",
            "=https",
            "--max-redirs",
            "0",
            "--connect-timeout",
            &connect_secs.to_string(),
            "--max-time",
            &max_time_secs.to_string(),
            "--config",
            "-",
        ])
        .stdin(Stdio::piped())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .process_group(0);

    let mut child = cmd.spawn().map_err(|_| CiError::ApiTransportFailed)?;

    if let Some(mut stdin) = child.stdin.take() {
        if stdin.write_all(stdin_config).is_err() {
            terminate(&mut child);
            return Err(CiError::ApiTransportFailed);
        }
    }

    let Some(mut stdout) = child.stdout.take() else {
        terminate(&mut child);
        return Err(CiError::ApiTransportFailed);
    };
    let fd = stdout.as_raw_fd();
    // SAFETY: fd is an owned, live ChildStdout descriptor.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        terminate(&mut child);
        return Err(CiError::ApiTransportFailed);
    }

    let mut bytes = Vec::new();
    let mut buf = [0u8; 8192];
    let mut eof = false;
    loop {
        if Instant::now() >= deadline {
            terminate(&mut child);
            return Err(CiError::Timeout);
        }
        if !eof {
            let nmax = cap
                .saturating_sub(bytes.len())
                .saturating_add(1)
                .min(buf.len());
            match stdout.read(&mut buf[..nmax]) {
                Ok(0) => eof = true,
                Ok(n) if n > cap.saturating_sub(bytes.len()) => {
                    terminate(&mut child);
                    return Err(CiError::ResponseLimitExceeded);
                }
                Ok(n) => {
                    bytes.extend_from_slice(&buf[..n]);
                    continue;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(_) => {
                    terminate(&mut child);
                    return Err(CiError::ApiTransportFailed);
                }
            }
        }
        if eof {
            match poll_finished(&mut child) {
                Ok(Some(status)) if status.success() => return Ok(bytes),
                Ok(Some(_)) => return Err(CiError::ApiTransportFailed),
                Ok(None) => {}
                Err(_) => {
                    terminate(&mut child);
                    return Err(CiError::ApiTransportFailed);
                }
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[cfg(not(unix))]
fn run_curl_bounded(
    _: &str,
    _: &[u8],
    _: u64,
    _: u64,
    _: usize,
    _: Instant,
) -> Result<Vec<u8>, CiError> {
    Err(CiError::UnsupportedPlatform)
}
