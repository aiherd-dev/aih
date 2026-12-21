use std::sync::Mutex;

/// Display untrusted metadata without allowing terminal control sequences.
/// Keep printable Unicode intact; JSON and terminal screen payloads use their
/// own encoders and should not pass through this display-only conversion.
pub fn terminal_label(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for character in text.chars() {
        if character.is_control() {
            out.extend(character.escape_default());
        } else {
            out.push(character);
        }
    }
    out
}

pub fn uuid_v4() -> String {
    let mut bytes = aih_ohttp::rand_bytes::<16>();
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = aih_ohttp::hex(&bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    )
}

/// Serializes every `osascript` invocation process-wide. Concurrent AppleScript
/// calls race and return empty output, so all captures/sends across the
/// AppleScript backends (Terminal.app, iTerm2) and all callers (UI watchers,
/// the question-detection daemon, list-building) run one at a time. The lock guards only
/// the subprocess call — nothing else.
static OSASCRIPT_LOCK: Mutex<()> = Mutex::new(());

const OSASCRIPT_LIMIT: std::time::Duration = std::time::Duration::from_secs(30);

/// Run `osascript -e <script>` under the global lock (blocking), killed after
/// [`OSASCRIPT_LIMIT`] so one hung script cannot stall every other caller.
pub fn run_osascript_locked(script: &str) -> std::io::Result<std::process::Output> {
    run_osascript_locked_bounded(script, OSASCRIPT_LIMIT)?.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("osascript did not finish within {OSASCRIPT_LIMIT:?}"),
        )
    })
}

/// Async wrapper: runs the locked, blocking call on a blocking thread so the
/// lock guard is never held across an `.await`.
pub async fn run_osascript_locked_async(script: &str) -> std::io::Result<std::process::Output> {
    let script = script.to_string();
    tokio::task::spawn_blocking(move || run_osascript_locked(&script))
        .await
        // Cancelled at runtime shutdown (e.g. socket bind failed) — an error, not a panic.
        .unwrap_or_else(|e| Err(std::io::Error::other(e)))
}

/// `run_osascript_locked` with its own limit: the child is killed after
/// `limit` and `Ok(None)` returned.
pub fn run_osascript_locked_bounded(
    script: &str,
    limit: std::time::Duration,
) -> std::io::Result<Option<std::process::Output>> {
    if !cfg!(target_os = "macos") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "AppleScript requires macOS",
        ));
    }
    let _guard = OSASCRIPT_LOCK.lock().unwrap();
    output_within(
        std::process::Command::new("osascript")
            .arg("-e")
            .arg(script),
        limit,
    )
}

/// `Command::output`, but the child is killed after `limit` and `Ok(None)`
/// returned.
pub fn output_within(
    cmd: &mut std::process::Command,
    limit: std::time::Duration,
) -> std::io::Result<Option<std::process::Output>> {
    // Some callers run inside a Tokio runtime. Drive child IO on a dedicated
    // thread so both sync callers and current-thread runtimes can use this API.
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()?;
                let mut command = tokio::process::Command::from(std::mem::replace(
                    cmd,
                    std::process::Command::new(""),
                ));
                let result = rt.block_on(command_output(&mut command, limit));
                *cmd = command.into_std();
                result
            })
            .join()
            .map_err(|_| std::io::Error::other("output worker stopped"))?
    })
}

pub(crate) async fn command_output(
    cmd: &mut tokio::process::Command,
    limit: std::time::Duration,
) -> std::io::Result<Option<std::process::Output>> {
    async fn drain(mut pipe: impl tokio::io::AsyncRead + Unpin) -> std::io::Result<Vec<u8>> {
        use tokio::io::AsyncReadExt;
        const MAX: usize = 8 << 20;
        let mut out = Vec::new();
        let mut buf = [0; 8192];
        loop {
            let n = pipe.read(&mut buf).await?;
            if n == 0 {
                return Ok(out);
            }
            if n > MAX - out.len() {
                return Err(std::io::Error::other("helper output exceeds 8 MiB"));
            }
            out.extend_from_slice(&buf[..n]);
        }
    }

    #[cfg(unix)]
    cmd.process_group(0);
    let mut child = cmd
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let stdout = child.stdout.take().unwrap();
    let stderr = child.stderr.take().unwrap();
    let result = tokio::time::timeout(limit, async {
        let (stdout, stderr) = tokio::try_join!(drain(stdout), drain(stderr))?;
        let status = child.wait().await?;
        Ok(std::process::Output {
            status,
            stdout,
            stderr,
        })
    })
    .await;
    if let Ok(Ok(output)) = result {
        return Ok(Some(output));
    }
    // Wait only after dropping the pipe readers. On Unix an unreaped leader
    // reserves the process-group ID even when a descendant still has a pipe.
    #[cfg(unix)]
    if let Some(pid) = child.id() {
        unsafe {
            libc::kill(-(pid as libc::pid_t), libc::SIGKILL);
        }
    }
    let _ = child.start_kill();
    let _ = tokio::time::timeout(std::time::Duration::from_secs(1), child.wait()).await;
    match result {
        Ok(Err(error)) => Err(error),
        _ => Ok(None),
    }
}

/// Async twin of `run_osascript_locked_bounded`, on a blocking thread.
pub async fn run_osascript_locked_bounded_async(
    script: &str,
    limit: std::time::Duration,
) -> std::io::Result<Option<std::process::Output>> {
    let script = script.to_string();
    tokio::task::spawn_blocking(move || run_osascript_locked_bounded(&script, limit))
        .await
        .unwrap_or_else(|e| Err(std::io::Error::other(e)))
}

pub fn tail_lines(text: &str, lines: usize) -> String {
    let text = text.trim_end();
    let start = text
        .rmatch_indices('\n')
        .nth(lines.saturating_sub(1))
        .map_or(0, |(i, _)| i + 1);
    if lines == 0 {
        String::new()
    } else {
        text[start..].to_string()
    }
}

/// The bytes a wire key name from `POST /api/tty/{name}/key` puts on the tty:
/// an arrow or escape, either bare or shifted, or a control letter. Also the
/// validator — `None` means the name is not one we accept.
pub fn key_bytes(key: &str) -> Option<String> {
    if let Some(letter) = key.strip_prefix("ctrl-") {
        let [b] = letter.as_bytes() else { return None };
        if !b.is_ascii_lowercase() {
            return None;
        }
        return Some(((b & 0x1f) as char).to_string());
    }
    if let Some(base) = key.strip_prefix("alt-") {
        let final_byte = match base {
            "up" => 'A',
            "down" => 'B',
            "right" => 'C',
            "left" => 'D',
            _ => return None,
        };
        return Some(format!("\x1b[1;3{final_byte}"));
    }
    let (base, shift) = match key.strip_prefix("shift-") {
        Some(base) => (base, true),
        None => (key, false),
    };
    let final_byte = match base {
        "up" => 'A',
        "down" => 'B',
        "right" => 'C',
        "left" => 'D',
        // Shift+Escape is not a thing a terminal can spell.
        "escape" if !shift => return Some("\x1b".into()),
        // DEL, not BS: what every terminal's Backspace has sent since the VT220,
        // and what a TUI reading raw bytes expects. 0x08 arrives as ^H instead.
        "backspace" if !shift => return Some("\x7f".into()),
        // Tab is not a CSI at all: 0x09, and shift-Tab is CSI Z (back-tab)
        // rather than the ";2" modifier the arrows take.
        "tab" => return Some(if shift { "\x1b[Z".into() } else { "\t".into() }),
        _ => return None,
    };
    Some(if shift {
        format!("\x1b[1;2{final_byte}")
    } else {
        format!("\x1b[{final_byte}")
    })
}

/// The platform's URL handler; callers still report launch failures.
pub fn url_launcher() -> &'static str {
    if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn labels_cannot_emit_terminal_controls_or_extra_rows() {
        let label = super::terminal_label("Mac 東京\x1b]52;c;YQ==\x07\nnext\trow\u{009b}31m");
        assert!(label.starts_with("Mac 東京"));
        assert!(label.contains("\\u{1b}]52;c;YQ==\\u{7}\\nnext\\trow"));
        assert!(!label.chars().any(char::is_control));
        assert_eq!(super::terminal_label("user's Mac"), "user's Mac");
    }
    use super::*;

    #[cfg(any(unix, windows))]
    #[test]
    fn output_within_kills_at_the_limit_and_drains_large_output() {
        #[cfg(unix)]
        let mut sleeper = {
            let mut cmd = std::process::Command::new("sleep");
            cmd.arg("30");
            cmd
        };
        #[cfg(windows)]
        let mut sleeper = {
            let mut cmd = std::process::Command::new("powershell.exe");
            cmd.args(["-NoProfile", "-Command", "Start-Sleep -Seconds 30"]);
            cmd
        };
        let start = std::time::Instant::now();
        let out = output_within(&mut sleeper, std::time::Duration::from_millis(300)).unwrap();
        assert!(out.is_none());
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        #[cfg(unix)]
        let mut writer = {
            let mut cmd = std::process::Command::new("head");
            cmd.args(["-c", "1000000", "/dev/zero"]);
            cmd
        };
        #[cfg(windows)]
        let mut writer = {
            let mut cmd = std::process::Command::new("powershell.exe");
            cmd.args([
                "-NoProfile",
                "-Command",
                "[Console]::Out.Write('x' * 1000000)",
            ]);
            cmd
        };
        let out = output_within(&mut writer, std::time::Duration::from_secs(10))
            .unwrap()
            .expect("killed before finishing");
        assert_eq!(out.stdout.len(), 1_000_000);
        assert!(out.status.success());
    }

    #[cfg(unix)]
    #[test]
    fn helper_deadline_includes_inherited_output_pipes() {
        let mut cmd = std::process::Command::new("sh");
        cmd.args(["-c", "sleep 3 &"]);
        let start = std::time::Instant::now();
        assert!(
            output_within(&mut cmd, std::time::Duration::from_millis(100))
                .unwrap()
                .is_none()
        );
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn osascript_is_killed_at_its_limit_and_frees_the_lock() {
        let start = std::time::Instant::now();
        let out = run_osascript_locked_bounded("delay 30", std::time::Duration::from_millis(500))
            .unwrap();
        assert!(out.is_none());
        assert!(start.elapsed() < std::time::Duration::from_secs(5));
        let out = run_osascript_locked("return \"after\"").unwrap();
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "after");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn osascript_output_larger_than_a_pipe_buffer_is_returned() {
        let script = "set s to \"a\"\nrepeat 18 times\nset s to s & s\nend repeat\nreturn s";
        let out = run_osascript_locked_bounded(script, std::time::Duration::from_secs(20))
            .unwrap()
            .expect("killed before finishing");
        assert_eq!(String::from_utf8_lossy(&out.stdout).trim().len(), 1 << 18);
    }

    #[test]
    fn tail_lines_keeps_the_end() {
        assert_eq!(tail_lines("a\nb\nc\n\n", 2), "b\nc");
        assert_eq!(tail_lines("a\nb", 5), "a\nb");
        assert_eq!(tail_lines("a\nb", 1), "b");
        assert_eq!(tail_lines("a\nb", 0), "");
    }

    #[test]
    fn key_bytes_covers_shift_and_ctrl() {
        // ctrl-c is the name every shipped client already sends.
        assert_eq!(key_bytes("ctrl-c").unwrap(), "\x03");
        assert_eq!(key_bytes("ctrl-o").unwrap(), "\x0f");
        assert_eq!(key_bytes("up").unwrap(), "\x1b[A");
        assert_eq!(key_bytes("shift-up").unwrap(), "\x1b[1;2A");
        assert_eq!(key_bytes("shift-left").unwrap(), "\x1b[1;2D");
        assert_eq!(key_bytes("escape").unwrap(), "\x1b");
        assert_eq!(key_bytes("backspace").unwrap(), "\x7f");
        assert_eq!(key_bytes("tab").unwrap(), "\t");
        assert_eq!(key_bytes("shift-tab").unwrap(), "\x1b[Z");
        assert_eq!(key_bytes("alt-up").unwrap(), "\x1b[1;3A");
        assert_eq!(key_bytes("alt-down").unwrap(), "\x1b[1;3B");
        for bad in [
            "ctrl-C",
            "ctrl-1",
            "ctrl-",
            "ctrl-ab",
            "shift-escape",
            "shift-backspace",
            "alt-escape",
            "meta-x",
            "",
        ] {
            assert!(key_bytes(bad).is_none(), "{bad} should be rejected");
        }
    }
}

/// Names a credential without printing it — the id in the device list, the
/// replay guard's key, and what a log line says instead of the secret.
pub fn secret_id(secret: &str) -> String {
    use sha2::{Digest, Sha256};
    let d = Sha256::digest(secret.as_bytes());
    d.iter().take(16).map(|b| format!("{b:02x}")).collect()
}
