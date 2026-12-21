//! The macOS twin of `user_service`: a per-user LaunchAgent for `aih serve`
//! (`docs/superpowers/specs/2026-11-16-launchd-herd-design.md`).
use crate::error::{AppError, Result};
use std::{
    io::{Read, Write},
    os::fd::AsRawFd,
    path::{Path, PathBuf},
    process::Command,
    time::{Duration, Instant},
};

pub const LABEL: &str = "dev.aiherd.herd";
const MARKER: &str = "<!-- Installed by aih install-launchd -->";
const EXIT_TIMEOUT: u64 = 60;
const ISOLATION: [&str; 5] = [
    "AIHERD_PROXY_CONFIG",
    "AIHERD_HTTP_CONFIG",
    "AIHERD_SERVE_RESTORE",
    "AIH_AUTH_CLIENT_DIR",
    "AIH_FDKEEPER_SOCK",
];

fn error(message: impl Into<String>) -> AppError {
    AppError::Client(message.into())
}

pub struct Job {
    pub label: String,
    pub program: PathBuf,
    pub socket: Option<String>,
    pub terminal: bool,
    pub env: Vec<(String, String)>,
    pub log: PathBuf,
}

fn xml(text: &str) -> Result<String> {
    if text.chars().any(char::is_control) {
        return Err(error("launchd values cannot contain control characters"));
    }
    Ok(text
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;"))
}

pub fn render(job: &Job) -> Result<String> {
    let program = job
        .program
        .to_str()
        .filter(|_| job.program.is_absolute())
        .ok_or_else(|| error("launchd installation requires an absolute UTF-8 executable path"))?;
    let log = job
        .log
        .to_str()
        .ok_or_else(|| error("launchd installation requires a UTF-8 log path"))?;
    let mut arguments = vec![program, "serve"];
    if job.terminal {
        arguments.push("--terminal");
    }
    if let Some(socket) = &job.socket {
        arguments.extend(["--socket", socket]);
    }
    let mut out = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n{MARKER}\n<plist version=\"1.0\">\n<dict>\n"
    );
    out += &format!(
        "\t<key>Label</key>\n\t<string>{}</string>\n",
        xml(&job.label)?
    );
    out += "\t<key>ProgramArguments</key>\n\t<array>\n";
    for argument in arguments {
        out += &format!("\t\t<string>{}</string>\n", xml(argument)?);
    }
    out += "\t</array>\n";
    if !job.env.is_empty() {
        out += "\t<key>EnvironmentVariables</key>\n\t<dict>\n";
        for (key, value) in &job.env {
            out += &format!(
                "\t\t<key>{}</key>\n\t\t<string>{}</string>\n",
                xml(key)?,
                xml(value)?
            );
        }
        out += "\t</dict>\n";
    }
    out += "\t<key>RunAtLoad</key>\n\t<true/>\n\t<key>KeepAlive</key>\n\t<true/>\n";
    // Stopping the job must not take the keeper or the pane shells with it.
    out += "\t<key>AbandonProcessGroup</key>\n\t<true/>\n";
    out += &format!("\t<key>ExitTimeOut</key>\n\t<integer>{EXIT_TIMEOUT}</integer>\n");
    out += "\t<key>ProcessType</key>\n\t<string>Interactive</string>\n";
    out += "\t<key>AssociatedBundleIdentifiers</key>\n\t<string>dev.aiherd.AIHerd</string>\n";
    for key in ["StandardOutPath", "StandardErrorPath"] {
        out += &format!("\t<key>{key}</key>\n\t<string>{}</string>\n", xml(log)?);
    }
    out += "</dict>\n</plist>\n";
    Ok(out)
}

/// Whether the file changed. A plist this command did not write survives
/// until `force`, and a link is never followed.
fn write_plist(path: &Path, content: &str, force: bool) -> Result<bool> {
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if !metadata.is_file() {
            return Err(error(format!(
                "{} is not a regular file; remove it first",
                path.display()
            )));
        }
        let existing = std::fs::read_to_string(path)?;
        if existing == content {
            return Ok(false);
        }
        if !existing.contains(MARKER) {
            if !force {
                return Err(error(format!(
                    "{} was not written by aih; use --force to replace it",
                    path.display()
                )));
            }
            std::fs::remove_file(path)?;
        }
    }
    aih_platform::atomic_write(path, content.as_bytes())?;
    Ok(true)
}

fn target(label: &str) -> String {
    format!("gui/{}/{label}", unsafe { libc::getuid() })
}

fn launchctl(args: &[&str]) -> Result<std::process::Output> {
    Command::new("/bin/launchctl")
        .args(args)
        .output()
        .map_err(|e| error(format!("cannot run launchctl: {e}")))
}

fn loaded(label: &str) -> Result<bool> {
    Ok(launchctl(&["print", &target(label)])?.status.success())
}

fn wait(limit: Duration, mut done: impl FnMut() -> Result<bool>) -> Result<bool> {
    let until = Instant::now() + limit;
    loop {
        if done()? {
            return Ok(true);
        }
        if Instant::now() >= until {
            return Ok(false);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn bootout(label: &str) -> Result<()> {
    if !loaded(label)? {
        return Ok(());
    }
    // Asynchronous: launchd SIGTERMs the herd and removes the job once it exits.
    launchctl(&["bootout", &target(label)])?;
    if !wait(Duration::from_secs(EXIT_TIMEOUT + 10), || {
        Ok(!loaded(label)?)
    })? {
        return Err(error(format!("launchd did not unload {label}")));
    }
    Ok(())
}

fn bootstrap(plist: &Path) -> Result<()> {
    let domain = format!("gui/{}", unsafe { libc::getuid() });
    let plist = plist.to_string_lossy();
    let mut last = String::new();
    // A job that has just been booted out is refused for a moment.
    for _ in 0..20 {
        let output = launchctl(&["bootstrap", &domain, &plist])?;
        if output.status.success() {
            return Ok(());
        }
        last = String::from_utf8_lossy(&output.stderr).trim().to_string();
        std::thread::sleep(Duration::from_millis(500));
    }
    Err(error(format!(
        "launchctl bootstrap {domain} failed: {last} (is this a login session with a GUI?)"
    )))
}

/// The version and pid of whoever answers on `socket`.
fn serving(socket: &str) -> Option<(String, i32)> {
    let mut stream = std::os::unix::net::UnixStream::connect(socket).ok()?;
    let mut pid: libc::pid_t = 0;
    let mut size = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    let found = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast(),
            &mut size,
        )
    };
    if found != 0 {
        return None;
    }
    stream.set_read_timeout(Some(Duration::from_secs(3))).ok()?;
    stream
        .write_all(b"GET /api/version HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .ok()?;
    let mut reply = String::new();
    stream.read_to_string(&mut reply).ok()?;
    let body = reply.split_once("\r\n\r\n")?.1.trim().to_string();
    Some((body, pid))
}

fn job_pid(label: &str) -> Option<i32> {
    let output = launchctl(&["print", &target(label)]).ok()?;
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| line.trim().strip_prefix("pid = ")?.parse().ok())
}

/// The path launchd will run. Canonical, so the keeper beside the binary is
/// found, unless that is a versioned Homebrew directory an upgrade deletes.
fn stable_program() -> Result<PathBuf> {
    let invoked = std::env::current_exe()?;
    let real = invoked.canonicalize()?;
    let versioned = real
        .components()
        .any(|c| matches!(c.as_os_str().to_str(), Some("Caskroom" | "Cellar")));
    Ok(if versioned {
        crate::ssh_client::formula_path(&real).unwrap_or(invoked)
    } else {
        real
    })
}

pub struct Options {
    pub force: bool,
    pub label: Option<String>,
    pub socket: Option<String>,
    pub no_terminal: bool,
}

fn job(options: &Options) -> Result<Job> {
    let scratch = std::env::var("AIHERD_HERD_TYPE").is_ok_and(|v| v == "scratch");
    let home = aih_platform::home()?;
    let Some(label) = options.label.clone() else {
        if scratch
            || options.socket.is_some()
            || ISOLATION.iter().any(|k| std::env::var_os(k).is_some())
        {
            return Err(error(
                "refusing to install the login herd from a scratch or isolated environment",
            ));
        }
        return Ok(Job {
            label: LABEL.into(),
            program: stable_program()?,
            socket: None,
            terminal: true,
            env: vec![],
            log: home.join("Library/Logs/aiherd-serve.log"),
        });
    };
    if label == LABEL || !scratch || options.socket.is_none() {
        return Err(error(
            "--label is for test rigs: it needs its own name, --socket and AIHERD_HERD_TYPE=scratch",
        ));
    }
    // launchd passes none of the caller's environment, so the rig's goes in the plist.
    let env = std::env::vars()
        .filter(|(k, _)| {
            k.starts_with("AIH")
                || k.starts_with("XDG_")
                || ["HOME", "PATH", "SHELL", "TERM", "TMUX_TMPDIR"].contains(&k.as_str())
        })
        .collect();
    Ok(Job {
        program: stable_program()?,
        socket: options.socket.clone(),
        terminal: !options.no_terminal,
        env,
        log: home.join(format!("Library/Logs/{label}.log")),
        label,
    })
}

fn plist_path(label: &str) -> Result<PathBuf> {
    Ok(aih_platform::home()?
        .join("Library/LaunchAgents")
        .join(format!("{label}.plist")))
}

pub fn install(options: Options) -> Result<()> {
    let job = job(&options)?;
    let version = env!("GIT_VERSION");
    let socket = job
        .socket
        .clone()
        .unwrap_or_else(crate::web::default_socket_path);
    let path = plist_path(&job.label)?;
    std::fs::create_dir_all(path.parent().unwrap())?;
    if let Some(log) = job.log.parent() {
        std::fs::create_dir_all(log)?;
    }
    let changed = write_plist(&path, &render(&job)?, options.force)?;
    let was_loaded = loaded(&job.label)?;
    if changed && was_loaded {
        bootout(&job.label)?;
    }
    if changed || !was_loaded {
        bootstrap(&path)?;
    } else if serving(&socket).is_some_and(|(running, _)| running != version) {
        // SIGTERM, never `kickstart -k`: the herd parks its sessions on the way out.
        launchctl(&["kill", "SIGTERM", &target(&job.label)])?;
    }
    let mut evicted = None;
    let up = wait(Duration::from_secs(EXIT_TIMEOUT + 30), || {
        let Some((running, pid)) = serving(&socket) else {
            return Ok(false);
        };
        if running == version && Some(pid) == job_pid(&job.label) {
            return Ok(true);
        }
        // A herd some app spawned still holds the socket. It parks on SIGTERM
        // and launchd's next start adopts what it parked.
        if Some(pid) != job_pid(&job.label) && evicted != Some(pid) {
            crate::shutdown::terminate(pid as u32);
            evicted = Some(pid);
        }
        Ok(false)
    })?;
    crate::cli_println!("Installed {}", path.display())?;
    if !up {
        return Err(error(format!(
            "{} is loaded but {version} is not answering on {socket}; see {}",
            job.label,
            job.log.display()
        )));
    }
    crate::cli_println!(
        "{} runs {} at login; {version} is serving.",
        job.label,
        job.program.display()
    )?;
    Ok(())
}

pub fn uninstall(label: Option<String>) -> Result<()> {
    let label = label.unwrap_or_else(|| LABEL.into());
    let path = plist_path(&label)?;
    bootout(&label)?;
    match std::fs::read_to_string(&path) {
        Ok(existing) if existing.contains(MARKER) => std::fs::remove_file(&path)?,
        Ok(_) => {
            return Err(error(format!(
                "{} was not written by aih; left in place",
                path.display()
            )))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    crate::cli_println!("Removed {label}; owned terminals stay with the keeper.")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(program: &str) -> Job {
        Job {
            label: "dev.aiherd.test".into(),
            program: program.into(),
            socket: Some("/tmp/a & b.sock".into()),
            terminal: false,
            env: vec![("AIHERD_HERD_TYPE".into(), "scratch".into())],
            log: "/tmp/<log>".into(),
        }
    }

    #[test]
    fn values_are_escaped_and_cannot_add_keys() {
        let plist = render(&job("/Applications/A&B.app/Contents/MacOS/aih")).unwrap();
        assert!(plist.contains("<string>/Applications/A&amp;B.app/Contents/MacOS/aih</string>"));
        assert!(plist.contains("<string>/tmp/a &amp; b.sock</string>"));
        assert!(plist.contains("<string>/tmp/&lt;log&gt;</string>"));
        assert!(plist.contains("<key>AbandonProcessGroup</key>\n\t<true/>"));
        assert!(!plist.contains("--terminal"));
        assert!(render(&job("/tmp/aih\n</string><key>UserName</key>")).is_err());
        assert!(render(&job("relative/aih")).is_err());
    }

    #[test]
    fn a_foreign_plist_survives_until_forced_and_a_link_is_not_followed() {
        let rig = tempfile::tempdir().unwrap();
        let path = rig.path().join("job.plist");
        std::fs::write(&path, "custom").unwrap();
        let ours = render(&job("/opt/aih/aih")).unwrap();
        assert!(write_plist(&path, &ours, false).is_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "custom");
        assert!(write_plist(&path, &ours, true).unwrap());
        assert!(!write_plist(&path, &ours, false).unwrap());
        let moved = render(&job("/opt/new/aih")).unwrap();
        assert!(write_plist(&path, &moved, false).unwrap());
        std::fs::remove_file(&path).unwrap();
        let other = rig.path().join("other");
        std::fs::write(&other, "keep").unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
        assert!(write_plist(&path, &ours, true).is_err());
        assert_eq!(std::fs::read_to_string(&other).unwrap(), "keep");
    }

    #[test]
    fn the_login_job_is_refused_from_a_scratch_or_isolated_environment() {
        let _g = crate::tunnel::tests::ENV
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let options = |label: Option<&str>, socket: Option<&str>| Options {
            force: false,
            label: label.map(Into::into),
            socket: socket.map(Into::into),
            no_terminal: true,
        };
        let old = std::env::var_os("AIHERD_HERD_TYPE");
        std::env::set_var("AIHERD_HERD_TYPE", "scratch");
        let refused = super::job(&options(None, None)).is_err();
        let rig = super::job(&options(Some("dev.aiherd.rig"), Some("/tmp/rig.sock")));
        let stolen = super::job(&options(Some(LABEL), Some("/tmp/rig.sock"))).is_err();
        std::env::remove_var("AIHERD_HERD_TYPE");
        let unmarked = super::job(&options(Some("dev.aiherd.rig"), Some("/tmp/rig.sock"))).is_err();
        if let Some(old) = old {
            std::env::set_var("AIHERD_HERD_TYPE", old);
        }
        assert!(refused && stolen && unmarked);
        let rig = rig.unwrap();
        assert!(!rig.terminal);
        assert!(rig
            .env
            .contains(&("AIHERD_HERD_TYPE".into(), "scratch".into())));
    }
}
