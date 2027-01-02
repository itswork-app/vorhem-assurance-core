//! Bounded subprocess stdout; never buffer arbitrary stderr or exceed a caller cap.
use std::process::Command;
use std::time::Instant;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProcessError {
    Io,
    OutputLimit,
    Timeout,
    NonzeroExit,
    UnsupportedRepositoryLayout,
    #[cfg(not(unix))]
    UnsupportedPlatform,
}

#[cfg(unix)]
pub(crate) fn run_bounded(
    command: &mut Command,
    cap: usize,
    deadline: Instant,
) -> Result<Vec<u8>, ProcessError> {
    use std::io::{ErrorKind, Read};
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;
    use std::process::{Child, Stdio};
    use std::time::Duration;

    fn kill_group(child: &Child) -> std::io::Result<()> {
        let pid = i32::try_from(child.id()).map_err(|_| ErrorKind::InvalidInput)?;
        if pid <= 1 {
            return Err(ErrorKind::InvalidInput.into());
        }
        // SAFETY: command is launched into its own group; the exclusive Child
        // owner must retain the unreaped leader until this numeric group signal.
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
        // WNOWAIT keeps the exited leader waitable and prevents premature PID
        // reuse before the process-group cleanup. Do not reap via try_wait.
        // The embedding process must not independently reap this Child.
        loop {
            // SAFETY: siginfo_t zero-init is appropriate for waitid WNOHANG;
            // waitid initializes the child event when one exists.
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
                // SAFETY: si_pid is the waitid child-event field. A zero PID
                // means no exited child was observed with WNOHANG.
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
        // If another reaper has taken the child on Linux, do not signal a
        // potentially reused numeric ID. This is not a general process sandbox.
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
        // EOF alone does not prove that group descendants exited: they can have
        // closed their copy of stdout. Kill the original group BEFORE reaping
        // the leader, preserving its actual success/nonzero exit status.
        let cleanup = kill_group(child);
        let status = child.wait()?;
        cleanup?;
        Ok(Some(status))
    }

    #[cfg(not(target_os = "linux"))]
    fn poll_finished(child: &mut Child) -> std::io::Result<Option<std::process::ExitStatus>> {
        // Existing non-Linux Unix behavior; successful/nonzero descendant
        // cleanup is not qualified on this platform.
        child.try_wait()
    }

    if Instant::now() >= deadline {
        return Err(ProcessError::Timeout);
    }
    let mut child = command
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|_| ProcessError::Io)?;
    let Some(mut stdout) = child.stdout.take() else {
        terminate(&mut child);
        return Err(ProcessError::Io);
    };
    let fd = stdout.as_raw_fd();
    // SAFETY: fd is an owned, live ChildStdout; fcntl only changes its file status.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        terminate(&mut child);
        return Err(ProcessError::Io);
    }
    let mut bytes = Vec::new();
    let mut buf = [0u8; 8192];
    let mut eof = false;
    loop {
        if Instant::now() >= deadline {
            terminate(&mut child);
            return Err(ProcessError::Timeout);
        }
        if !eof {
            // Read at most the remaining budget plus one overflow-detection byte.
            // The extra byte is never retained in the output vector.
            let nmax = cap
                .saturating_sub(bytes.len())
                .saturating_add(1)
                .min(buf.len());
            match stdout.read(&mut buf[..nmax]) {
                Ok(0) => eof = true,
                Ok(n) if n > cap.saturating_sub(bytes.len()) => {
                    terminate(&mut child);
                    return Err(ProcessError::OutputLimit);
                }
                Ok(n) => {
                    let needed = bytes.len() + n;
                    if needed > bytes.capacity() {
                        let capacity = bytes
                            .capacity()
                            .saturating_mul(2)
                            .max(buf.len())
                            .max(needed)
                            .min(cap);
                        if bytes.try_reserve_exact(capacity - bytes.len()).is_err() {
                            terminate(&mut child);
                            return Err(ProcessError::OutputLimit);
                        }
                    }
                    bytes.extend_from_slice(&buf[..n]);
                    continue;
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(_) => {
                    terminate(&mut child);
                    return Err(ProcessError::Io);
                }
            }
        }
        if eof {
            match poll_finished(&mut child) {
                Ok(Some(status)) if status.success() => return Ok(bytes),
                Ok(Some(_)) => return Err(ProcessError::NonzeroExit),
                Ok(None) => {}
                Err(_) => {
                    terminate(&mut child);
                    return Err(ProcessError::Io);
                }
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

// No unbounded fallback on platforms whose pipe and child cancellation semantics
// have not yet been implemented and tested (notably Windows).
#[cfg(not(unix))]
pub(crate) fn run_bounded(_: &mut Command, _: usize, _: Instant) -> Result<Vec<u8>, ProcessError> {
    Err(ProcessError::UnsupportedPlatform)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::time::Duration;
    #[test]
    fn accepts_exact_size_and_rejects_next_byte() {
        let mut exact = Command::new("sh");
        exact.args(["-c", "printf 12345678"]);
        assert_eq!(
            run_bounded(&mut exact, 8, Instant::now() + Duration::from_secs(1)).unwrap(),
            b"12345678"
        );
        let mut extra = Command::new("sh");
        extra.args(["-c", "printf 123456789"]);
        assert_eq!(
            run_bounded(&mut extra, 8, Instant::now() + Duration::from_secs(1)),
            Err(ProcessError::OutputLimit)
        );
    }
    #[test]
    fn nonterminating_child_has_deadline() {
        let start = Instant::now();
        let mut command = Command::new("sh");
        command.args(["-c", "while :; do :; done"]);
        assert_eq!(
            run_bounded(&mut command, 8, start + Duration::from_millis(50)),
            Err(ProcessError::Timeout)
        );
        assert!(start.elapsed() < Duration::from_secs(2));
    }
    #[test]
    fn exited_child_with_descendant_holding_pipe_is_bounded() {
        let start = Instant::now();
        let mut command = Command::new("sh");
        command.args(["-c", "sleep 20 & exit 0"]);
        assert_eq!(
            run_bounded(&mut command, 8, start + Duration::from_millis(50)),
            Err(ProcessError::Timeout)
        );
        assert!(start.elapsed() < Duration::from_secs(2));
    }
    #[test]
    fn ignores_stderr_and_detects_nonzero() {
        let mut command = Command::new("sh");
        command.args(["-c", "printf diagnostic >&2; exit 1"]);
        assert_eq!(
            run_bounded(&mut command, 0, Instant::now() + Duration::from_secs(1)),
            Err(ProcessError::NonzeroExit)
        );
    }
    // Use only a synthetic fixture command: a descendant deliberately closes its
    // inherited stdio, writes a start marker, then attempts a delayed local write.
    // This tests same-process-group cleanup, not containment of session escape.
    #[cfg(target_os = "linux")]
    #[test]
    fn linux_descendants_cannot_outlive_bounded_invocation() {
        use std::fs;
        let root =
            std::env::temp_dir().join(format!("assurance_process_probe_{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        struct Cleanup(std::path::PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let cleanup = Cleanup(root);
        let cases = [
            ("success", "printf done; exit 0", Ok(b"done".to_vec())),
            ("nonzero", "exit 7", Err(ProcessError::NonzeroExit)),
            ("timeout", "sleep 5", Err(ProcessError::Timeout)),
            (
                "overflow",
                "printf 123456789",
                Err(ProcessError::OutputLimit),
            ),
        ];
        let mut survived = Vec::new();
        for (label, ending, expected) in cases {
            let started = cleanup.0.join(format!("{label}.started"));
            let late = cleanup.0.join(format!("{label}.late"));
            let script = format!(
                r#"(printf started > "$1"; sleep 0.4; printf late > "$2") </dev/null >/dev/null 2>&1 &
while [ ! -f "$1" ]; do sleep 0.005; done
{ending}"#
            );
            let mut cmd = Command::new("sh");
            cmd.args(["-c", &script, "probe"]).arg(&started).arg(&late);
            let begin = Instant::now();
            let deadline = begin
                + if label == "timeout" {
                    Duration::from_millis(150)
                } else {
                    Duration::from_secs(2)
                };
            let outcome = run_bounded(&mut cmd, 8, deadline);
            assert_eq!(outcome, expected, "{label}");
            assert!(started.is_file(), "{label}: descendant never started");
            assert!(begin.elapsed() < Duration::from_secs(3), "{label}");
            std::thread::sleep(Duration::from_millis(650));
            let escaped = late.exists();
            eprintln!("{label}: expected result; delayed descendant write={escaped}");
            if escaped {
                survived.push(label);
            }
        }
        assert!(
            survived.is_empty(),
            "descendants outlived bounded invocation: {survived:?}"
        );
    }
}
