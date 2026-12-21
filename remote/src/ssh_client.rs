//! `aih ssh`: the client half of `docs/ssh-relay.md`. The user's `ssh` is
//! pointed at us as its ProxyCommand; we are a russh server that accepts every
//! authentication (the sealed envelope is the credential that counts), turn
//! its channel callbacks into RFC 4254 packets, and post them through the
//! relay to the herd. What the herd answers rides one chunked sealed GET and
//! is replayed onto the session.

use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use russh::server::{Auth, Handle, Handler, Msg, Session};
use russh::{Channel, ChannelId};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tracing::{debug, info, warn};

use crate::error::{AppError, Result};
use crate::relay_client::{Creds, Dial, POST_TIMEOUT};
use aih_sshwire::{
    decode_batch, encode, env_request, exec_request, pty_request, subsystem_request, window_change,
    Packet, Reader, STREAM_HEADER,
};
use aih_sshwire::{direct_tcpip, open_session};

#[cfg_attr(windows, path = "windows/banner.rs")]
mod banner;
mod rdp;
mod vnc;
pub use rdp::{run_rdp, run_rdp_disable, run_rdp_enable, run_rdp_list_desktops};

// Coalesce whole packets to amortize HTTP/encryption/acknowledgement overhead.
// This is a target (one packet may overshoot), not a transfer timeout limit.
const BATCH: usize = 1024 * 1024;
fn err(s: impl Into<String>) -> AppError {
    AppError::Client(s.into())
}
fn support_dir() -> PathBuf {
    aih_platform::root(aih_platform::Root::Data)
}

/// Cut off as many whole packets as `held` holds, leaving the rest for the next
/// chunk. One packet on the wire is a big-endian u32 length and that many
/// bytes (`aih_sshwire::encode`).
fn take_whole(held: &mut Vec<u8>) -> Option<Vec<u8>> {
    let mut end = 0;
    while held.len() >= end + 4 {
        let n = u32::from_be_bytes(held[end..end + 4].try_into().unwrap()) as usize;
        if held.len() < end + 4 + n {
            break;
        }
        end += 4 + n;
    }
    (end > 0).then(|| held.drain(..end).collect())
}

/// The russh side of one ssh session: callbacks become packets on `tx`.
type Pending = Arc<Mutex<HashMap<u32, russh::server::ChannelOpenHandle>>>;

struct Bridge {
    tx: mpsc::UnboundedSender<Packet>,
    chans: Arc<Mutex<HashMap<u32, ChannelId>>>,
    /// Opens the herd has yet to answer: a `direct-tcpip` is confirmed or
    /// refused by whether the herd could connect, so ssh hears the truth.
    pending: Pending,
    handle: Arc<Mutex<Option<Handle>>>,
    next: u32,
    /// Write halves only: russh blocks the session on an unread read half's 100-message queue.
    held: Vec<russh::ChannelWriteHalf<Msg>>,
}

impl Bridge {
    fn num(&self, id: ChannelId) -> u32 {
        self.chans
            .lock()
            .unwrap()
            .iter()
            .find(|(_, v)| **v == id)
            .map(|(k, _)| *k)
            .unwrap_or(0)
    }
    fn send(&self, p: Packet) {
        let _ = self.tx.send(p);
    }
}

impl Handler for Bridge {
    type Error = russh::Error;

    async fn auth_none(&mut self, _user: &str) -> std::result::Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }
    async fn auth_password(
        &mut self,
        _user: &str,
        _password: &str,
    ) -> std::result::Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }
    async fn auth_publickey(
        &mut self,
        _user: &str,
        _key: russh::server::VerifiedPublicKey<'_>,
    ) -> std::result::Result<Auth, Self::Error> {
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: russh::server::ChannelOpenHandle,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        let n = self.next;
        self.next += 1;
        self.chans.lock().unwrap().insert(n, channel.id());
        *self.handle.lock().unwrap() = Some(session.handle());
        self.held.push(channel.split().1);
        reply.accept().await;
        self.send(open_session(n));
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host: &str,
        port: u32,
        orig: &str,
        orig_port: u32,
        reply: russh::server::ChannelOpenHandle,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        let n = self.next;
        self.next += 1;
        self.chans.lock().unwrap().insert(n, channel.id());
        *self.handle.lock().unwrap() = Some(session.handle());
        self.held.push(channel.split().1);
        self.pending.lock().unwrap().insert(n, reply);
        self.send(direct_tcpip(n, host, port, orig, orig_port));
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        self.send(pty_request(self.num(channel), term, col_width, row_height));
        session.channel_success(channel)
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        value: &str,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        self.send(env_request(self.num(channel), name, value));
        session.channel_success(channel)
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        self.send(Packet::Request {
            recipient: self.num(channel),
            kind: "shell".into(),
            want_reply: true,
            rest: Vec::new(),
        });
        session.channel_success(channel)
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        self.send(exec_request(self.num(channel), data));
        session.channel_success(channel)
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        // Answered by the herd, not here: whether it has an sftp-server is its
        // fact, and `sftp` prints "subsystem request failed" on a refusal.
        let _ = session;
        self.send(subsystem_request(self.num(channel), name));
        Ok(())
    }

    async fn window_change_request(
        &mut self,
        channel: ChannelId,
        col_width: u32,
        row_height: u32,
        _pix_width: u32,
        _pix_height: u32,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        self.send(window_change(self.num(channel), col_width, row_height));
        Ok(())
    }

    async fn data(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        self.send(Packet::Data {
            recipient: self.num(channel),
            data: data.to_vec(),
        });
        Ok(())
    }

    async fn channel_eof(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        self.send(Packet::Eof {
            recipient: self.num(channel),
        });
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> std::result::Result<(), Self::Error> {
        self.send(Packet::Close {
            recipient: self.num(channel),
        });
        Ok(())
    }
}

/// The host key `ssh` sees. One for every herd (the wrapper pins it under one
/// `HostKeyAlias`); it proves nothing the sealed path has not already proved.
fn host_key() -> Result<russh::keys::PrivateKey> {
    let path = std::env::var("AIH_SSH_HOST_KEY")
        .map(PathBuf::from)
        .unwrap_or_else(|_| support_dir().join("ssh_host_ed25519"));
    if !path.exists() {
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let st = std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", ""])
            .arg("-f")
            .arg(&path)
            .status()?;
        if !st.success() {
            return Err(err("ssh-keygen failed to mint the host key"));
        }
    }
    russh::keys::load_secret_key(&path, None).map_err(|e| err(format!("{}: {e}", path.display())))
}

const SSH_OPTIONS_WITH_VALUE: &str = "bBcDEeFIiJLlmOoPpQRSWw";

/// Split what the user typed into ssh's options and the remote command, so
/// the destination lands between them where ssh wants it.
pub fn split_ssh_args(args: &[String]) -> (Vec<String>, Vec<String>) {
    let mut opts = Vec::new();
    let mut i = 0;
    while i < args.len() && args[i].starts_with('-') && args[i].len() > 1 && args[i] != "--" {
        opts.push(args[i].clone());
        // OpenSSH accepts bundled flags, including a value-taking flag at
        // the end (`-vp 22`) or with its value attached (`-vp22`).
        let value_flag = args[i][1..]
            .char_indices()
            .find(|(_, flag)| SSH_OPTIONS_WITH_VALUE.contains(*flag));
        if value_flag.is_some_and(|(offset, flag)| offset + flag.len_utf8() == args[i].len() - 1)
            && i + 1 < args.len()
        {
            i += 1;
            opts.push(args[i].clone());
        }
        i += 1;
    }
    if args.get(i).is_some_and(|a| a == "--") {
        i += 1;
    }
    (opts, args[i..].to_vec())
}

/// Whether SSH options allow the wrapper's interactive pane UI. Inspect only
/// option letters: `-o SendEnv=N` is data, while `-vN` disables a session.
pub fn ssh_interactive_session(opts: &[String]) -> bool {
    let mut i = 0;
    while let Some(arg) = opts.get(i) {
        for (offset, flag) in arg[1..].char_indices() {
            if matches!(flag, 'N' | 'T') {
                return false;
            }
            if SSH_OPTIONS_WITH_VALUE.contains(flag) {
                if offset + flag.len_utf8() == arg.len() - 1 {
                    i += 1;
                }
                break;
            }
        }
        i += 1;
    }
    true
}

#[cfg(unix)]
fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

/// Where the wrappers keep the one host key they all see, so the `aiherd`
/// alias never lands in `~/.ssh/known_hosts`.
fn known_hosts_path() -> PathBuf {
    std::env::var("AIH_SSH_KNOWN_HOSTS")
        .map(PathBuf::from)
        .unwrap_or_else(|_| support_dir().join("ssh_known_hosts"))
}

/// The ssh options every wrapper passes: our ProxyCommand, one host alias and
/// one known_hosts file for every herd, first contact accepted.
fn ssh_options(proxy_command: &str) -> Vec<String> {
    let _ = std::fs::create_dir_all(support_dir());
    vec![
        "-o".into(),
        format!("ProxyCommand={proxy_command}"),
        "-o".into(),
        "HostKeyAlias=aiherd".into(),
        "-o".into(),
        "StrictHostKeyChecking=accept-new".into(),
        "-o".into(),
        format!(
            "UserKnownHostsFile={}",
            ssh_config_quote(&known_hosts_path().to_string_lossy())
        ),
    ]
}

/// OpenSSH parses -o as configuration even when no shell is involved.
fn ssh_config_quote(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Rsync parses its remote shell itself: a doubled quote inside a quoted
/// argument represents a literal quote; backslashes stay literal.
fn rsync_shell_command(args: &[String]) -> String {
    args.iter()
        .map(|arg| format!("\"{}\"", arg.replace('"', "\"\"")))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Git uses a POSIX shell for core.sshCommand, including Git for Windows.
fn git_shell_command(args: &[String]) -> String {
    args.iter()
        .map(|arg| format!("'{}'", arg.replace('\'', "'\\''")))
        .collect::<Vec<_>>()
        .join(" ")
}

/// Locate Git's subcommand without confusing values of global options with it.
fn git_clone_index(args: &[String]) -> Option<usize> {
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        if matches!(
            arg.as_str(),
            "-C" | "-c"
                | "--git-dir"
                | "--work-tree"
                | "--namespace"
                | "--config-env"
                | "--super-prefix"
        ) {
            i += 2;
        } else if arg.starts_with('-') {
            i += 1;
        } else {
            return (arg == "clone").then_some(i);
        }
    }
    None
}

/// Git only emits these OpenSSH options before its destination. Reject unknown
/// options rather than accidentally identifying an option value as the host.
fn git_ssh_host(args: &[String]) -> Result<&str> {
    let mut i = 0;
    while let Some(arg) = args.get(i) {
        if arg == "--" {
            return args
                .get(i + 1)
                .map(|host| host.rsplit('@').next().unwrap_or(host))
                .ok_or_else(|| err("missing Git SSH host"));
        }
        if matches!(arg.as_str(), "-p" | "-o" | "-l" | "-F" | "-i") {
            i += 2;
        } else if matches!(arg.as_str(), "-4" | "-6" | "-G" | "-T" | "-v")
            || ["-p", "-o", "-l", "-F", "-i"]
                .iter()
                .any(|flag| arg.starts_with(flag) && arg.len() > flag.len())
        {
            i += 1;
        } else if arg.starts_with('-') {
            return Err(err(format!("unsupported Git SSH option {arg:?}")));
        } else {
            return Ok(arg.rsplit('@').next().unwrap_or(arg));
        }
    }
    Err(err("missing Git SSH host"))
}

/// Keep the delegated tool's status, including the shell convention for a
/// Unix signal (for example Ctrl+C is 130, rather than an SSH failure 255).
fn child_exit_code(status: std::process::ExitStatus) -> i32 {
    if let Some(code) = status.code() {
        return code;
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        if let Some(signal) = status.signal() {
            return 128 + signal;
        }
    }
    255
}

/// `%n`, not `%h`: an ssh_config `Host` of the same name must not rename the herd.
fn named_herd_proxy_command(exe: &std::path::Path) -> String {
    let version = std::process::Command::new("ssh")
        .arg("-V")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stderr).into_owned())
        .unwrap_or_default();
    proxy_command_for(exe, &version)
}

/// OpenSSH before 8.1 has no `%n` in ProxyCommand and aborts on it.
fn proxy_command_for(exe: &std::path::Path, ssh_version: &str) -> String {
    let token = if openssh_version(ssh_version).is_some_and(|v| v >= (8, 1)) {
        "%n"
    } else {
        "%h"
    };
    format!(
        "{} ssh -c {}",
        shell_quote(&exe.to_string_lossy()),
        shell_quote(token)
    )
}

fn openssh_version(banner: &str) -> Option<(u32, u32)> {
    let rest = banner.split("OpenSSH_").nth(1)?;
    let rest = rest.strip_prefix("for_Windows_").unwrap_or(rest);
    let mut parts = rest.split(|c: char| !c.is_ascii_digit());
    Some((parts.next()?.parse().ok()?, parts.next()?.parse().ok()?))
}

/// Persisted repo-local adapter: saved herd names use AIHerd, other SSH hosts
/// retain the user's ordinary OpenSSH configuration and authentication.
pub fn run_git_ssh(args: &[String]) -> Result<()> {
    let host = git_ssh_host(args)?;
    let is_herd = crate::connection::rows()?.iter().any(|row| {
        row["name"]
            .as_str()
            .is_some_and(|name| name.eq_ignore_ascii_case(host))
            && row["link"]
                .as_str()
                .is_some_and(|link| crate::relay_client::relay_base(link).is_some())
    });
    let mut c = std::process::Command::new("ssh");
    if is_herd {
        let exe = std::env::current_exe()?;
        c.args(ssh_options(&named_herd_proxy_command(&exe)));
    }
    let st = c
        .args(args)
        .status()
        .map_err(|e| err(format!("ssh: {e}")))?;
    std::process::exit(child_exit_code(st));
}

/// `aih scp` / `aih rsync` / `aih git`: the tool's own interface, with a herd's name where
/// a host goes (`mmic:path`). ssh expands `%n` to that name in the
/// ProxyCommand, so one option string serves every herd on the command line —
/// `scp -3 a:x b:y` included.
pub fn run_tool(tool: &str, args: &[String]) -> Result<()> {
    let exe = std::env::current_exe()?;
    let opts = ssh_options(&named_herd_proxy_command(&exe));
    let mut c = std::process::Command::new(tool);
    match tool {
        "scp" => {
            c.args(&opts).args(args);
        }
        "git" => {
            let exe = persistent_client_path(exe);
            let command =
                git_shell_command(&[exe.to_string_lossy().into_owned(), "__git-ssh".into()]);
            let mut args = args.to_vec();
            if let Some(i) = git_clone_index(&args) {
                args.splice(
                    i + 1..i + 1,
                    [
                        format!("--config=core.sshCommand={command}"),
                        "--config=ssh.variant=ssh".into(),
                    ],
                );
            }
            c.env("GIT_SSH_COMMAND", command)
                .env("GIT_SSH_VARIANT", "ssh")
                .args(&args);
        }
        "rsync" => {
            let mut shell = vec!["ssh".into()];
            shell.extend(opts);
            c.arg("-e").arg(rsync_shell_command(&shell)).args(args);
        }
        _ => return Err(err(format!("no wrapper for {tool}"))),
    }
    let st = c.status().map_err(|e| err(format!("{tool}: {e}")))?;
    std::process::exit(child_exit_code(st));
}

/// Homebrew can resolve the link to Cellar/aih/VERSION/libexec/aih before
/// launching us. Derive its stable opt link without trusting argv or PATH.
pub(crate) fn formula_path(real: &std::path::Path) -> Option<PathBuf> {
    let rack = real.parent()?.parent()?.parent()?;
    if !real.ends_with("libexec/aih") || !rack.ends_with("Cellar/aih") {
        return None;
    }
    let path = rack.parent()?.parent()?.join("opt/aih/bin/aih");
    (path.canonicalize().ok()? == real).then_some(path)
}

/// Keep the Homebrew link in Git configuration across upgrades. Ensure it
/// resolves to this executable so a different program earlier in PATH cannot
/// become the repo's SSH command.
fn persistent_client_path(exe: PathBuf) -> PathBuf {
    let actual = exe.canonicalize().unwrap_or_else(|_| exe.clone());
    if let Some(path) = formula_path(&actual) {
        return path;
    }
    let Some(invoked) = std::env::args_os().next().map(PathBuf::from) else {
        return exe;
    };
    if invoked.file_name().and_then(|name| name.to_str()) != Some("aihc") {
        return exe;
    }
    let matches = |path: &std::path::Path| path.canonicalize().is_ok_and(|path| path == actual);
    if invoked.components().count() > 1 {
        if let Ok(path) = std::path::absolute(&invoked) {
            if matches(&path) {
                return path;
            }
        }
    } else if let Some(path) = std::env::var_os("PATH") {
        for directory in std::env::split_paths(&path) {
            if let Ok(candidate) = std::path::absolute(directory.join(&invoked)) {
                if matches(&candidate) {
                    return candidate;
                }
            }
        }
    }
    exe
}

/// `aih ssh <herd> [ssh args]`: exec ssh with us as its ProxyCommand.
fn proxy_command(herd: Option<&str>, creds_flags: &[(&str, Option<&str>)]) -> Result<String> {
    let exe = std::env::current_exe()?;
    let mut pc = format!("{} ssh --connect", shell_quote(&exe.to_string_lossy()));
    for (flag, v) in creds_flags {
        if let Some(v) = v {
            pc.push_str(&format!(" {flag} {}", shell_quote(v)));
        }
    }
    if let Some(h) = herd {
        // OpenSSH expands percent escapes before it starts the ProxyCommand shell.
        pc.push_str(&format!(" {}", shell_quote(&h.replace('%', "%%"))));
    }
    Ok(pc)
}

fn destination(herd: Option<&str>) -> String {
    // The proxy resolves the exact saved label. OpenSSH still needs a hostname
    // token it can parse, even though it never resolves this destination.
    let host = herd.unwrap_or("aiherd").replace(
        |character: char| !character.is_alphanumeric() && !matches!(character, '.' | '_' | '-'),
        "-",
    );
    format!("aih@{host}")
}

/// OpenSSH's own diagnostics, separate from the proxy's tracing and the
/// remote command's stderr. Reserve a private file before passing it to -E.
fn openssh_log(dir: &std::path::Path) -> std::io::Result<PathBuf> {
    loop {
        let path = dir.join(format!(
            "aih-ssh-{}-openssh-{}.log",
            std::process::id(),
            aih_ohttp::hex(&aih_ohttp::rand_bytes::<8>())
        ));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&path) {
            Ok(_) => return Ok(path),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
}

pub fn run_wrapper(
    herd: Option<&str>,
    creds_flags: &[(&str, Option<&str>)],
    args: &[String],
    attach: Option<&str>,
    dial: impl Fn() -> Result<Arc<Dial>>,
) -> Result<()> {
    use std::io::IsTerminal;
    let pc = proxy_command(herd, creds_flags)?;
    let (opts, cmd) = split_ssh_args(args);
    let reattach =
        cmd.is_empty() && crate::pane_cli::interactive() && ssh_interactive_session(&opts);
    let id = aih_ohttp::hex(&aih_ohttp::rand_bytes::<8>());
    let lost = std::env::temp_dir().join(format!("aih-ssh-{id}"));
    let mut shell = Shell {
        id,
        tty: attach.map(str::to_string),
        pid: None,
    };
    let mut d = None;
    let terminal = if crate::pane_cli::interactive()
        && std::io::stderr().is_terminal()
        && ssh_interactive_session(&opts)
    {
        match banner::Terminal::new() {
            Ok(terminal) => Some(terminal),
            Err(e) => {
                {
                    let _ =
                        crate::cli_eprintln!("aih ssh: could not initialize terminal banner: {e}");
                };
                None
            }
        }
    } else {
        None
    };
    loop {
        // One SetEnv, not two: ssh honours only the first `-o SetEnv=` and
        // drops the rest.
        let setenv = match &shell.tty {
            Some(tty) => format!("AIH_PANE={tty} AIH_CONTROL=1"),
            None => format!("AIH_SHELL_ID={} AIH_CONTROL=1", shell.id),
        };
        let _ = std::fs::remove_file(&lost);
        let log = openssh_log(&std::env::temp_dir());
        let mut command = std::process::Command::new("ssh");
        // Logging failure must not prevent a connection; OpenSSH then keeps
        // its usual terminal diagnostics.
        match &log {
            Ok(path) => {
                command.arg("-E").arg(path);
            }
            Err(e) => {
                let _ = crate::cli_eprintln!("aih ssh: could not create OpenSSH log: {e}");
            }
        }
        if let Some(terminal) = &terminal {
            terminal.configure(&mut command);
        }
        let mut child = command
            .args(ssh_options(&pc))
            .args(["-o", &format!("SetEnv={setenv}")])
            .args(&opts)
            .arg(destination(herd))
            .args(&cmd)
            .env(LOST_ENV, &lost)
            .spawn()?;
        info!(ssh_pid = child.id(), tty = ?shell.tty, log = ?log.as_ref().ok(), "ssh: OpenSSH started");
        let output = terminal
            .as_ref()
            .map(|terminal| terminal.forward(child.stdout.take().unwrap()));
        let st = wait_for_ssh(&mut child)?;
        if let Some(output) = output {
            let _ = output.join();
        }
        paint_banner(None);
        let code = child_exit_code(st);
        info!(ssh_pid = child.id(), code, "ssh: OpenSSH exited");
        if code != 0 {
            if let Ok(path) = &log {
                {
                    let _ = crate::cli_eprintln!(
                        "aih ssh: OpenSSH exited with {code}; diagnostics: {}",
                        path.display()
                    );
                };
            }
        }
        if !reattach || code != 255 || std::fs::remove_file(&lost).is_err() {
            drop(terminal);
            std::process::exit(code);
        }
        match shell.find(&dial, &mut d) {
            Some(tty) => {
                info!(%tty, "ssh: reattaching to owned pane");
                {
                    let _ = crate::cli_eprintln!("aih ssh: reattaching to {tty}");
                };
            }
            None => {
                warn!("ssh: the shell is no longer on the herd");
                {
                    let _ = crate::cli_eprintln!("aih ssh: the shell is no longer on the herd");
                };
                drop(terminal);
                std::process::exit(code);
            }
        }
    }
}

/// OpenSSH's ~^Z restores the tty and stops only itself. A plain Child::wait
/// misses that transition, leaving our wrapper in the foreground forever.
#[cfg(unix)]
fn wait_for_ssh(child: &mut std::process::Child) -> std::io::Result<std::process::ExitStatus> {
    use std::os::unix::process::ExitStatusExt;

    drop(child.stdin.take());
    let pid = child.id() as libc::pid_t;
    loop {
        let mut status = 0;
        let result = unsafe { libc::waitpid(pid, &mut status, libc::WUNTRACED) };
        if result == -1 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if libc::WIFSTOPPED(status) {
            info!(ssh_pid = pid, "ssh: suspended; suspending wrapper");
            paint_banner(None);
            // Stop the whole wrapper, including its terminal-output threads.
            // The shell resumes our job with SIGCONT on `fg`. SSH normally
            // receives that too; explicitly resume it for callers that resume
            // only the wrapper PID. SIGSTOP also works when the launcher has
            // ignored SIGTSTP. Never signal the caller's process group.
            unsafe { libc::raise(libc::SIGSTOP) };
            if unsafe { libc::kill(pid, libc::SIGCONT) } == -1 {
                return Err(std::io::Error::last_os_error());
            }
            info!(ssh_pid = pid, "ssh: resumed");
        } else {
            return Ok(std::process::ExitStatus::from_raw(status));
        }
    }
}

struct Shell {
    id: String,
    tty: Option<String>,
    pid: Option<i64>,
}

impl Shell {
    fn find(
        &mut self,
        dial: &impl Fn() -> Result<Arc<Dial>>,
        d: &mut Option<Arc<Dial>>,
    ) -> Option<String> {
        let mut wait = 1;
        let mut history = RetryHistory::default();
        loop {
            let attempted_at = attempt_time();
            if d.is_none() {
                match dial() {
                    Ok(ready) => *d = Some(ready),
                    Err(e) => {
                        history.failed(attempted_at, retry_reason("finding shell", &e));
                        count_down(&history, std::time::Duration::from_secs(wait));
                        wait = (wait * 2).min(30);
                        continue;
                    }
                }
            }
            match d.as_ref().map(|d| d.get("/api/panes")) {
                Some(Ok((200, body))) => {
                    let v: serde_json::Value = serde_json::from_slice(&body).ok()?;
                    let p = v["panes"].as_array()?.iter().find(|p| {
                        p["shell_id"] == self.id.as_str()
                            || (self.tty.as_deref().is_some_and(|t| p["tty"] == t)
                                && self.pid.is_none_or(|pid| p["pid"] == pid))
                    })?;
                    self.tty = Some(p["tty"].as_str()?.to_string());
                    self.pid = p["pid"].as_i64();
                    return self.tty.clone();
                }
                Some(Ok((code @ 502..=504, _))) => {
                    history.failed(attempted_at, format!("finding shell: HTTP {code}"))
                }
                Some(Err(e)) => history.failed(attempted_at, retry_reason("finding shell", &e)),
                None => unreachable!(),
                Some(Ok(_)) => return None,
            }
            count_down(&history, std::time::Duration::from_secs(wait));
            wait = (wait * 2).min(30);
        }
    }
}

/// A loopback port nobody holds, never 5900: Screen Sharing.app treats a
/// forward to its own port as itself.
fn free_port() -> Result<u16> {
    loop {
        let l = std::net::TcpListener::bind("127.0.0.1:0")?;
        let p = l.local_addr()?.port();
        if p != 5900 {
            return Ok(p);
        }
    }
}

/// `aih vnc-tunnel <herd>`: forward a local port to the herd's Screen Sharing
/// over the ssh path (`docs/vnc-relay.md`), then hand the URL to Screen
/// Sharing.app. The tunnel is the session: this runs until ssh exits or Ctrl-C.
pub fn run_vnc_tunnel(herd: Option<&str>, port: Option<u16>, no_open: bool) -> Result<()> {
    let port = match port {
        Some(p) => p,
        None => free_port()?,
    };
    let pc = proxy_command(herd, &[])?;
    let child = std::process::Command::new("ssh")
        .args(ssh_options(&pc))
        .args(["-N", "-o", "ExitOnForwardFailure=yes", "-L"])
        .arg(format!("{port}:127.0.0.1:5900"))
        .arg(destination(herd))
        .spawn()?;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let st = wait_vnc_forward(child, addr, std::time::Duration::from_secs(30), || {
        let url = format!("vnc://127.0.0.1:{port}");
        crate::cli_println!("{url}")?;
        if !no_open {
            let ok = std::process::Command::new(crate::util::url_launcher())
                .arg(&url)
                .status()
                .map(|s| s.success())
                .unwrap_or(false);
            if !ok {
                let _ = crate::cli_eprintln!(
                    "aih vnc: could not launch Screen Sharing; if it refuses a local address, run\n  \
                     defaults write com.apple.ScreenSharing skipLocalAddressCheck -boolean YES"
                );
            }
        }
        let _ = crate::cli_eprintln!(
            "aih vnc: the screen is on {url} while this runs; Ctrl-C ends it."
        );
        Ok(())
    })?;
    std::process::exit(child_exit_code(st));
}

/// std::process::Child does not terminate or reap on drop. Keep ownership until
/// readiness, output and waiting have all completed, including error returns.
struct VncTunnelChild(std::process::Child);

impl Drop for VncTunnelChild {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

fn wait_vnc_forward(
    child: std::process::Child,
    addr: std::net::SocketAddr,
    timeout: std::time::Duration,
    ready: impl FnOnce() -> Result<()>,
) -> Result<std::process::ExitStatus> {
    let mut child = VncTunnelChild(child);
    // ssh listens only once it is in; poll the port rather than parse -v.
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Some(st) = child.0.try_wait()? {
            return Err(err(format!(
                "ssh exited with {} before the forward came up",
                child_exit_code(st)
            )));
        }
        if std::net::TcpStream::connect_timeout(&addr, std::time::Duration::from_millis(200))
            .is_ok()
        {
            break;
        }
        if std::time::Instant::now() > deadline {
            return Err(err("the forward never came up"));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    ready()?;
    Ok(child.0.wait()?)
}

/// `aih vnc <herd> --enable`: have `aih serve` log into its own Screen Sharing
/// with these credentials and report whether it worked, so `aih vnc <herd>`
/// then needs no password sheet. The credentials cross the relay sealed and
/// are stored only in the herd's memory.
pub fn run_vnc_enable(creds: Creds, user: &str, pass: &str, target: Option<&str>) -> Result<()> {
    let dial = Dial::new(creds);
    let mut body = serde_json::json!({ "user": user, "password": pass });
    if let Some(t) = target {
        body["target"] = serde_json::json!(t);
    }
    let (st, resp) = dial.post_timeout(
        "/api/vnc/enable",
        &[("content-type", "application/json")],
        body.to_string().as_bytes(),
        std::time::Duration::from_secs(30),
    )?;
    let v: serde_json::Value = serde_json::from_slice(&resp).unwrap_or_default();
    if st != 200 {
        return Err(err(format!(
            "could not enable VNC ({st}): {}",
            v["error"].as_str().unwrap_or("unknown error")
        )));
    }
    if v["ok"].as_bool().unwrap_or(false) {
        crate::cli_println!("vnc enabled — `aih vnc <herd>` now needs no password")?;
        Ok(())
    } else {
        Err(err(format!(
            "the herd could not enable screen sharing: {}",
            v["error"].as_str().unwrap_or("unknown error")
        )))
    }
}

/// Prefer the remote capability; backend names support herds predating the
/// additive flag. Older macOS herds advertised neither field.
fn vnc_requires_credentials(status: &serde_json::Value) -> Result<bool> {
    match status.get("requires_credentials") {
        Some(serde_json::Value::Bool(required)) => Ok(*required),
        Some(_) => Err(err("invalid VNC credential capability from herd")),
        None => match status["backend"].as_str() {
            Some("gnome-mutter") => Ok(false),
            Some("apple-vnc") | None => Ok(true),
            Some(backend) => Err(err(format!("unsupported VNC backend: {backend}"))),
        },
    }
}

fn vnc_enable_request(
    status: &serde_json::Value,
    interactive: bool,
    explicit_enable: bool,
    credentials: impl FnOnce() -> Result<(String, String)>,
) -> Result<Option<serde_json::Value>> {
    if status["armed"].as_bool() == Some(true) {
        return Ok(None);
    }
    if status["available"].as_bool() == Some(false) {
        return Err(err(format!(
            "desktop sharing is unavailable: {}",
            status["reason"]
                .as_str()
                .unwrap_or("the herd has no available desktop backend")
        )));
    }
    let required = vnc_requires_credentials(status)?;
    if !interactive && (required || !explicit_enable) {
        let command = if required {
            "aih vnc <herd> --enable -u <user> --password-stdin"
        } else {
            "aih vnc <herd> --enable"
        };
        return Err(err(format!(
            "VNC is not enabled on this herd — run `{command}` first"
        )));
    }
    if !required {
        return Ok(Some(serde_json::json!({})));
    }
    let (user, password) = credentials()?;
    if user.trim().is_empty() {
        return Err(err("cancelled — VNC not enabled"));
    }
    Ok(Some(
        serde_json::json!({"user":user.trim(),"password":password}),
    ))
}

fn prompt_vnc_credentials() -> Result<(String, String)> {
    require_credential_terminal()?;
    crate::cli_eprintln!("VNC is not enabled on this herd yet. Its Apple Screen Sharing backend")?;
    crate::cli_eprintln!(
        "requires a macOS account and password. Leave the account blank to cancel."
    )?;
    crate::cli_eprint!("  macOS account: ")?;
    std::io::stderr().flush()?;
    let user = prompt_line()?;
    if user.trim().is_empty() {
        return Err(err("cancelled — VNC not enabled"));
    }
    let password = prompt_password("  password: ")?;
    Ok((user, password))
}

fn enable_vnc_from_status(
    dial: &Dial,
    status: &serde_json::Value,
    explicit: bool,
    target: Option<&str>,
) -> Result<()> {
    let Some(mut body) = vnc_enable_request(
        status,
        std::io::IsTerminal::is_terminal(&std::io::stdin()),
        explicit,
        prompt_vnc_credentials,
    )?
    else {
        return Ok(());
    };
    if let Some(target) = target {
        body["target"] = target.into();
    }
    if body.get("user").is_none() {
        {
            let _ = crate::cli_eprintln!(
                "This desktop backend needs no credentials to enable VNC. Enabling…"
            );
        };
    } else {
        {
            let _ = crate::cli_eprintln!("Enabling VNC…");
        };
    }
    let (code, response) = dial.post_timeout(
        "/api/vnc/enable",
        &[("content-type", "application/json")],
        body.to_string().as_bytes(),
        std::time::Duration::from_secs(30),
    )?;
    let response: serde_json::Value = serde_json::from_slice(&response)
        .map_err(|e| err(format!("invalid VNC enable response: {e}")))?;
    if code != 200 || response["ok"].as_bool() != Some(true) {
        return Err(err(format!(
            "could not enable VNC ({code}): {}",
            response["error"]
                .as_str()
                .unwrap_or("the herd could not enable desktop sharing")
        )));
    }
    {
        let _ = crate::cli_eprintln!("VNC enabled.");
    };
    Ok(())
}

/// Explicit --enable without -u discovers what the remote backend needs.
/// Apple still prompts on a terminal; credential-free backends work headlessly.
pub fn run_vnc_enable_auto(creds: Creds, target: Option<&str>) -> Result<()> {
    let dial = Dial::new(creds);
    let (code, body) = dial.get("/api/vnc/status")?;
    if code != 200 {
        return Err(err(format!("herd answered {code} for vnc status")));
    }
    let mut status: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|e| err(format!("invalid VNC status response: {e}")))?;
    if target.is_some() {
        // An explicit Apple endpoint can be used even by a Linux herd.
        status =
            serde_json::json!({"armed":false,"backend":"apple-vnc","requires_credentials":true});
    }
    enable_vnc_from_status(&dial, &status, true, target)?;
    crate::cli_println!("vnc enabled — `aih vnc <herd>` now needs no password")?;
    Ok(())
}

/// `aih vnc <herd> --disable`: forget the herd's stored credentials.
pub fn run_vnc_disable(creds: Creds) -> Result<()> {
    let dial = Dial::new(creds);
    dial.post("/api/vnc/disable", &[], &[])?;
    crate::cli_println!("vnc disabled")?;
    Ok(())
}

/// `aih vnc <herd>`: listen locally and carry raw RFB to `aih serve` over the
/// relay (`docs/vnc-relay.md`). The herd fronts the viewer security `None` and
/// backs the real login itself, so Screen Sharing.app opens with no password
/// sheet. The listener is the session: this runs until Ctrl-C.
pub fn run_vnc(creds: Creds, port: Option<u16>, no_open: bool) -> Result<()> {
    let dial = Arc::new(Dial::new(creds));
    dial.start_monitor()?;
    let (st, body) = dial.get("/api/vnc/status")?;
    if st != 200 {
        return Err(err(format!("herd answered {st} for vnc status")));
    }
    let status: serde_json::Value = serde_json::from_slice(&body)
        .map_err(|e| err(format!("invalid VNC status response: {e}")))?;
    enable_vnc_from_status(&dial, &status, false, None)?;
    let port = match port {
        Some(p) => p,
        None => free_port()?,
    };
    let listener = std::net::TcpListener::bind(("127.0.0.1", port))?;
    // A throwaway password in the URL: the herd fronts VNC Authentication (so
    // Screen Sharing.app, which refuses `None` over the 3.3 it negotiates, is
    // happy), and it never checks the response, so this value is irrelevant —
    // it only keeps the password sheet from ever showing.
    let url = format!("vnc://:aihvnc@127.0.0.1:{port}");
    crate::cli_println!("{url}")?;
    if !no_open {
        let ok = std::process::Command::new(crate::util::url_launcher())
            .arg(&url)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if !ok {
            {
                let _ = crate::cli_eprintln!(
                "aih vnc: could not launch Screen Sharing; if it refuses a local address, run\n  \
                 defaults write com.apple.ScreenSharing skipLocalAddressCheck -boolean YES"
            );
            };
        }
    }
    {
        let _ = crate::cli_eprintln!(
            "aih vnc: the screen is on {url} while this runs; Ctrl-C ends it."
        );
    };
    // The viewer refusing to connect is silent on every other surface: no
    // session on the herd, no bytes, no error here. Say it once.
    let seen = Arc::new(std::sync::atomic::AtomicBool::new(false));
    {
        let seen = Arc::clone(&seen);
        let url = url.clone();
        std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_secs(10));
            if !seen.load(std::sync::atomic::Ordering::Relaxed) {
                {
                    let _ = crate::cli_eprintln!(
                        "aih vnc: nothing has connected to {url} after 10s \u{2014} the viewer \
                     refused it or was closed."
                    );
                };
            }
        });
    }
    for conn in listener.incoming() {
        let sock = conn?;
        seen.store(true, std::sync::atomic::Ordering::Relaxed);
        let d = Arc::clone(&dial);
        std::thread::spawn(move || {
            if let Err(e) = vnc::pipe(sock, d) {
                {
                    let _ = crate::cli_eprintln!("aih vnc: session ended: {e}");
                };
            }
        });
    }
    Ok(())
}

// Only confirmed deduplicating herds permit input retries. Their requests use
// a size-aware transfer budget with socket/stream progress monitoring. Keep
// the initial/legacy and final Disconnect deadlines: they cannot be replayed
// using the same safety assumptions.
const SSH_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(250);
const SSH_RESTART_GRACE: std::time::Duration = std::time::Duration::from_secs(30);
const LOST_ENV: &str = "AIH_SSH_LOST";

#[derive(Default)]
struct RetryHistory {
    last: Option<(String, String)>,
    previous_count: u64,
    previous_reasons: Vec<(String, u64)>,
}

impl RetryHistory {
    fn failed(&mut self, at: String, reason: String) {
        // Keep terminal control sequences and multiline errors out of the bar.
        let reason: String = reason
            .chars()
            .map(|c| if c.is_control() { ' ' } else { c })
            .collect();
        if let Some((_, previous)) = self.last.replace((at, reason)) {
            self.previous_count = self.previous_count.saturating_add(1);
            if let Some((_, count)) = self
                .previous_reasons
                .iter_mut()
                .find(|(r, _)| *r == previous)
            {
                *count = count.saturating_add(1);
            } else {
                if self.previous_reasons.len() == 3 {
                    self.previous_reasons.remove(0);
                }
                self.previous_reasons.push((previous, 1));
            }
        }
    }

    fn lines(&self) -> String {
        let last = match &self.last {
            Some((at, reason)) => format!("Last failed attempt: {at}\nReason: {reason}"),
            None => "Last attempt: in progress\nReason: awaiting response; no failure yet".into(),
        };
        let reasons = self
            .previous_reasons
            .iter()
            .map(|(reason, count)| format!("{count}× {reason}"))
            .collect::<Vec<_>>()
            .join("; ");
        format!(
            "{last}\nPrevious failed attempts: {}{}",
            self.previous_count,
            if reasons.is_empty() {
                String::new()
            } else {
                format!(" · {reasons}")
            }
        )
    }
}

fn attempt_time() -> String {
    let t = unsafe { libc::time(std::ptr::null_mut()) };
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    #[cfg(unix)]
    unsafe {
        libc::localtime_r(&t, &mut tm)
    };
    #[cfg(windows)]
    unsafe {
        libc::localtime_s(&mut tm, &t)
    };
    format!("{:02}:{:02}:{:02} local", tm.tm_hour, tm.tm_min, tm.tm_sec)
}

fn retry_reason(direction: &str, error: &impl std::fmt::Display) -> String {
    let full = error.to_string();
    // Relay errors include URLs and several nested wrappers before the cause.
    // Show the cause in the bar; the diagnostics retain the complete error.
    format!("{direction}: {}", full.rsplit(": ").next().unwrap_or(&full))
}

#[derive(Default)]
struct TransportStatus {
    pending: Option<std::time::Instant>,
    pending_at: Option<String>,
    input_lost: bool,
    output_lost: bool,
    retries: [Option<std::time::Instant>; 2],
    since: Option<std::time::Instant>,
    history: RetryHistory,
    diagnosis: crate::relay_client::diagnostics::Snapshot,
    session_missing: [bool; 2],
    last_response: Option<u64>,
}

impl TransportStatus {
    fn message(&mut self, now: std::time::Instant) -> Option<String> {
        let stalled = self
            .pending
            .is_some_and(|p| now.duration_since(p) >= std::time::Duration::from_secs(2));
        if !stalled && !self.input_lost && !self.output_lost {
            if self.since.take().is_some() {
                self.history = RetryHistory::default();
            }
            return None;
        }
        let since = *self.since.get_or_insert(self.pending.unwrap_or(now));
        let elapsed = now.duration_since(since).as_secs();
        let retry = |index: usize, active: bool| {
            if !active {
                return "ready".to_string();
            }
            match self.retries[index].filter(|t| *t > now) {
                Some(next) => format!(
                    "in {:.1}s",
                    (next.duration_since(now).as_secs_f64() * 10.0).ceil() / 10.0
                ),
                None => "in progress".into(),
            }
        };
        let reason = if self.session_missing.iter().any(|v| *v) {
            "Herd is reachable, but this SSH session is unavailable"
        } else {
            self.diagnosis
                .reason
                .as_deref()
                .unwrap_or(if self.input_lost || self.output_lost {
                    "SSH connection interrupted; cause unknown"
                } else {
                    "Waiting for the herd to acknowledge SSH input"
                })
        };
        let context = match self.diagnosis.last_response.max(self.last_response) {
            Some(at) => format!(
                "Last herd response: {}",
                crate::relay_client::diagnostics::local_time(at)
            ),
            None => match self.diagnosis.relay_seen {
                Some(at) => format!(
                    "Relay last saw herd: {}",
                    crate::relay_client::diagnostics::local_time(at)
                ),
                None => "Last herd response: unknown".into(),
            },
        };
        let history = match &self.history.last {
            Some((at, _)) => format!(
                "Failed attempts: {} · last {at}",
                self.history.previous_count.saturating_add(1)
            ),
            None => "Failed attempts: 0 · waiting for response".into(),
        };
        Some(format!(
            "aih ssh: connection is stalled · waiting {elapsed}s\n{reason}\n{context}\n{history}\nRetry: input {} · output {}",
            retry(0, self.input_lost || self.pending.is_some()), retry(1, self.output_lost)
        ))
    }
}

fn paint_banner(message: Option<&str>) {
    banner::paint(message);
}

/// Only this worker publishes session banner updates. The wrapper serializes
/// their rendering with terminal output; input/output retries only report state.
struct TransportBanner {
    state: Arc<Mutex<TransportStatus>>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    worker: Option<std::thread::JoinHandle<()>>,
}

impl TransportBanner {
    fn new(dial: Arc<Dial>) -> Self {
        use std::io::IsTerminal;
        let state = Arc::new(Mutex::new(TransportStatus::default()));
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker = if std::io::stderr().is_terminal() {
            let state = Arc::clone(&state);
            let stop = Arc::clone(&stop);
            Some(std::thread::spawn(move || {
                let mut previous = None;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let snapshot = dial.diagnostic_snapshot();
                    let message = {
                        let mut state = state.lock().unwrap();
                        state.diagnosis = snapshot;
                        state.message(std::time::Instant::now())
                    };
                    if message.is_some() {
                        dial.refresh_diagnostics();
                    }
                    if message != previous {
                        paint_banner(message.as_deref());
                        previous = message;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                if previous.is_some() {
                    paint_banner(None);
                }
            }))
        } else {
            None
        };
        Self {
            state,
            stop,
            worker,
        }
    }
}

impl Drop for TransportBanner {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

fn count_down(history: &RetryHistory, total: std::time::Duration) {
    use std::io::IsTerminal;
    if !std::io::stderr().is_terminal() {
        return std::thread::sleep(total);
    }
    let end = std::time::Instant::now() + total;
    loop {
        let left = end.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            break;
        }
        paint_banner(Some(&format!(
            "aih ssh: reconnecting\n{}\nnext attempt in {:.1}s",
            history.lines(),
            (left.as_secs_f64() * 10.0).ceil() / 10.0
        )));
        std::thread::sleep(left.min(std::time::Duration::from_millis(100)));
    }
    paint_banner(None);
}

/// Human credentials require both an input terminal and a visible prompt.
fn require_credential_terminal() -> Result<()> {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Err(err(
            "credentials require terminal stdin and stderr; use --user and --password-stdin",
        ));
    }
    Ok(())
}

/// Read a line from stdin, newline trimmed. EOF is cancellation, not a value.
fn prompt_line() -> Result<String> {
    require_credential_terminal()?;
    #[cfg(unix)]
    {
        read_credential_line(false)
    }
    #[cfg(not(unix))]
    {
        let mut s = String::new();
        if std::io::stdin().read_line(&mut s)? == 0 {
            return Err(err("credential input closed (EOF)"));
        }
        Ok(s.trim_end_matches(['\n', '\r']).to_owned())
    }
}

/// Retain the exact terminal configuration without depending on an external helper.
#[cfg(unix)]
struct PasswordEcho {
    fd: libc::c_int,
    saved: Option<libc::termios>,
}
#[cfg(unix)]
impl PasswordEcho {
    fn disable(fd: libc::c_int) -> Result<Self> {
        let mut saved: libc::termios = unsafe { std::mem::zeroed() };
        if unsafe { libc::tcgetattr(fd, &mut saved) } != 0 {
            return Err(err(
                "cannot read terminal settings; password input cancelled",
            ));
        }
        let mut guard = Self {
            fd,
            saved: Some(saved),
        };
        let mut quiet = saved;
        quiet.c_lflag &= !(libc::ECHO | libc::ECHONL);
        if unsafe { libc::tcsetattr(fd, libc::TCSANOW, &quiet) } != 0 {
            // Retain the guard in case a platform partially applied the settings.
            let _ = guard.restore();
            return Err(err(
                "cannot disable terminal echo; password input cancelled",
            ));
        }
        Ok(guard)
    }

    fn restore(&mut self) -> Result<()> {
        if let Some(saved) = &self.saved {
            if unsafe { libc::tcsetattr(self.fd, libc::TCSANOW, saved) } != 0 {
                return Err(err("could not restore terminal settings"));
            }
            self.saved = None;
        }
        Ok(())
    }
}
#[cfg(unix)]
impl Drop for PasswordEcho {
    fn drop(&mut self) {
        // Ordinary completion reports restoration failure; errors also restore.
        let _ = self.restore();
    }
}

#[cfg(unix)]
static PASSWORD_SIGNAL: std::sync::atomic::AtomicI32 = std::sync::atomic::AtomicI32::new(0);
#[cfg(unix)]
extern "C" fn password_signal(signal: libc::c_int) {
    PASSWORD_SIGNAL.store(signal, std::sync::atomic::Ordering::Relaxed);
}
#[cfg(unix)]
struct PasswordSignals(Vec<(libc::c_int, libc::sigaction)>);
#[cfg(unix)]
impl PasswordSignals {
    fn install() -> Result<Self> {
        PASSWORD_SIGNAL.store(0, std::sync::atomic::Ordering::Relaxed);
        let mut guard = Self(Vec::new());
        for signal in [
            libc::SIGINT,
            libc::SIGTERM,
            libc::SIGHUP,
            libc::SIGQUIT,
            libc::SIGTSTP,
        ] {
            let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
            let mut saved: libc::sigaction = unsafe { std::mem::zeroed() };
            action.sa_sigaction = password_signal as *const () as usize;
            unsafe { libc::sigemptyset(&mut action.sa_mask) };
            if unsafe { libc::sigaction(signal, &action, &mut saved) } != 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            guard.0.push((signal, saved));
        }
        Ok(guard)
    }
}
#[cfg(unix)]
impl Drop for PasswordSignals {
    fn drop(&mut self) {
        for (signal, saved) in &self.0 {
            unsafe { libc::sigaction(*signal, saved, std::ptr::null_mut()) };
        }
    }
}

/// Do not consume password bytes until disabling echo has succeeded.
#[cfg(unix)]
fn prompt_password(prompt: &str) -> Result<String> {
    require_credential_terminal()?;
    let _signals = PasswordSignals::install()?;
    let mut echo = PasswordEcho::disable(libc::STDIN_FILENO)?;
    crate::cli_eprint!("{prompt}")?;
    std::io::stderr().flush()?;
    let pass = read_credential_line(true);
    echo.restore()?;
    crate::cli_eprintln!()?;
    pass
}

#[cfg(not(unix))]
fn prompt_password(_prompt: &str) -> Result<String> {
    Err(err(
        "secure terminal password input unavailable; use --user and --password-stdin",
    ))
}

#[cfg(unix)]
fn read_credential_line(interruptible: bool) -> Result<String> {
    // A bounded poll also observes signals delivered to another runtime thread.
    let mut bytes = Vec::new();
    loop {
        if interruptible && PASSWORD_SIGNAL.load(std::sync::atomic::Ordering::Relaxed) != 0 {
            return Err(err("password input cancelled"));
        }
        let mut poll = libc::pollfd {
            fd: libc::STDIN_FILENO,
            events: libc::POLLIN,
            revents: 0,
        };
        let ready = unsafe { libc::poll(&mut poll, 1, 100) };
        if ready < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error.into());
        }
        if ready == 0 {
            continue;
        }
        let mut byte = 0u8;
        let n = unsafe { libc::read(libc::STDIN_FILENO, (&mut byte as *mut u8).cast(), 1) };
        if n < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error.into());
        }
        if n == 0 && bytes.is_empty() {
            return Err(err("credential input closed (EOF)"));
        }
        if n == 0 || byte == b'\n' {
            break;
        }
        bytes.push(byte);
    }
    String::from_utf8(bytes)
        .map(|s| s.trim_end_matches('\r').to_owned())
        .map_err(|_| err("password must be UTF-8"))
}

/// Speak SSH on `io`, forward through `dial`. Returns when the session ends.
pub async fn bridge<I>(io: I, dial: Arc<Dial>) -> Result<()>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    bridge_until_shutdown(io, dial, std::future::pending()).await
}

async fn bridge_until_shutdown<I>(
    io: I,
    dial: Arc<Dial>,
    shutdown: impl std::future::Future<Output = ()> + Send,
) -> Result<()>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let banner = TransportBanner::new(Arc::clone(&dial));
    dial.start_monitor()?;
    let stream_id = aih_ohttp::hex(&aih_ohttp::rand_bytes::<16>());
    let shutdown_stream = stream_id.clone();
    info!(stream = %stream_id, "ssh: bridge started");
    let path = format!("/api/ssh/{stream_id}");
    let (tx, mut rx) = mpsc::unbounded_channel::<Packet>();
    let chans: Arc<Mutex<HashMap<u32, ChannelId>>> = Default::default();
    let pending: Pending = Default::default();
    let handle: Arc<Mutex<Option<Handle>>> = Default::default();
    let tx_end = tx.clone();
    let (in_tx, mut in_rx) = mpsc::unbounded_channel::<Packet>();
    let (opened_tx, opened_rx) = std::sync::mpsc::channel::<()>();
    let (failed, mut failure) = tokio::sync::watch::channel::<Option<String>>(None);

    // A transport failure ends the whole SSH connection, including established
    // channels and pending opens. Synthesizing OpenFailure for an established
    // channel removed its mapping before Failure could close it, leaving ssh stuck.
    let opened = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stopping = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let fail_all = {
        let failed = failed.clone();
        let opened = Arc::clone(&opened);
        let stopping = Arc::clone(&stopping);
        let stream = stream_id.clone();
        move |why: &str| {
            // A failed final Disconnect must not turn an intentional ~. into
            // the wrapper's automatic reattach loop during an outage.
            if stopping.load(std::sync::atomic::Ordering::SeqCst) {
                return;
            }
            if failed.send_if_modified(|reason| {
                if reason.is_some() {
                    return false;
                }
                *reason = Some(why.to_string());
                true
            }) {
                warn!(%stream, reason = why, "ssh: disconnecting");
                {
                    let _ = crate::cli_eprintln!("aih ssh: {why}; disconnecting");
                };
                if opened.load(std::sync::atomic::Ordering::SeqCst) {
                    if let Some(p) = std::env::var_os(LOST_ENV) {
                        let _ = std::fs::write(p, "");
                    }
                }
            }
        }
    };

    // Sender: one POST in flight, batching what piled up meanwhile. `?seq=`
    // numbers the batch so a herd that answers 200 skips what a resend
    // repeats; only then is a failed POST safe to send again.
    let d = Arc::clone(&dial);
    let p = path.clone();
    let sid = stream_id.clone();
    let fail = fail_all.clone();
    let stop = failed.clone();
    let status = Arc::clone(&banner.state);
    let sender = std::thread::spawn(move || {
        let headers = [
            (STREAM_HEADER, sid.as_str()),
            ("content-type", "application/octet-stream"),
        ];
        let mut first = true;
        let mut sent: u64 = 0;
        let mut resumable = false;
        while let Some(pkt) = rx.blocking_recv() {
            if stop.borrow().is_some() {
                return;
            }
            let mut body = encode(&pkt);
            let mut count = 1;
            let mut last = matches!(pkt, Packet::Disconnect);
            while body.len() < BATCH {
                match rx.try_recv() {
                    Ok(p) => {
                        last |= matches!(p, Packet::Disconnect);
                        body.extend(encode(&p));
                        count += 1;
                    }
                    Err(_) => break,
                }
            }
            let url = format!("{p}?seq={sent}");
            let mut attempt: u32 = 0;
            let mut missing_since: Option<std::time::Instant> = None;
            loop {
                if stop.borrow().is_some() {
                    return;
                }
                {
                    let mut s = status.lock().unwrap();
                    s.pending = Some(std::time::Instant::now());
                    s.pending_at = Some(attempt_time());
                    s.retries[0] = None;
                }
                let attempted_at = attempt_time();
                let r = if resumable && !last {
                    d.post_transfer(&url, &headers, &body)
                } else {
                    d.post_timeout(&url, &headers, &body, POST_TIMEOUT)
                };
                let fallback_gap = matches!(&r, Ok((200, b)) if resumable && std::str::from_utf8(b).ok().and_then(|s| s.parse::<u64>().ok()).is_none());
                if matches!(r, Ok((404, _))) || fallback_gap {
                    missing_since.get_or_insert_with(std::time::Instant::now);
                } else {
                    missing_since = None;
                }
                let missing_in_grace =
                    missing_since.is_some_and(|t| t.elapsed() < SSH_RESTART_GRACE);
                let transient = matches!(r, Err(_) | Ok((502..=504, _)))
                    || (resumable
                        && missing_in_grace
                        && (matches!(r, Ok((404, _))) || fallback_gap));
                if transient && resumable && !last {
                    debug!(stream = %sid, seq = sent, packets = count, attempt,
                        status = ?r.as_ref().ok().map(|(status, _)| *status),
                        error = ?r.as_ref().err().map(ToString::to_string),
                        "ssh: input batch failed; resending");
                    let delay = SSH_RETRY_DELAY;
                    {
                        let mut s = status.lock().unwrap();
                        s.input_lost = true;
                        s.session_missing[0] = matches!(r, Ok((404, _))) || fallback_gap;
                        if r.is_ok() {
                            s.last_response = Some(crate::ohttp::now());
                        }
                        let reason = match &r {
                            Err(e) => retry_reason("input", e),
                            Ok((code, _)) => format!("input: HTTP {code}"),
                        };
                        s.history.failed(attempted_at, reason);
                        s.retries[0] = Some(std::time::Instant::now() + delay);
                    }
                    std::thread::sleep(delay);
                    attempt = attempt.saturating_add(1);
                    continue;
                }
                {
                    let mut s = status.lock().unwrap();
                    s.pending = None;
                    s.input_lost = false;
                    s.session_missing[0] = false;
                    if r.is_ok() {
                        s.last_response = Some(crate::ohttp::now());
                    }
                    s.retries[0] = None;
                }
                // The route answers 200 or 204 and nothing else does: an older
                // herd's fallback serves the dashboard page for any path, with a 200
                // and no count for a body.
                match r {
                    Ok((200, b)) if std::str::from_utf8(&b).is_ok_and(|b| b.parse::<u64>().is_ok()) => {
                        resumable = true
                    }
                    Ok((204, _)) => {}
                    Ok((404 | 410, _)) => return fail("the herd lost the session"),
                    // The route rejected the body: a herd that speaks ssh, but an
                    // older dialect of these packets.
                    Ok((400, _)) => {
                        return fail(
                            "the herd runs an older aih that cannot read this client's packets — update aih there",
                        )
                    }
                    Ok((status, _)) => {
                        return fail(&format!(
                            "the herd answered {status} for {p}: it predates ssh support — update aih there"
                        ))
                    }
                    Err(e) => return fail(&e.to_string()),
                }
                if attempt > 0 {
                    info!(stream = %sid, seq = sent, packets = count, attempt, "ssh: input batch landed after resending");
                }
                break;
            }
            sent += count;
            if first {
                first = false;
                let _ = opened_tx.send(());
                opened.store(true, std::sync::atomic::Ordering::SeqCst);
            }
            if last {
                break;
            }
        }
    });

    // Reader: the herd's packets, re-attached if the stream drops before Close.
    // `?from=` is how many arrived, so a herd that kept its log resends what a
    // dead stream swallowed; an older herd ignores it and resumes its queue.
    let d = Arc::clone(&dial);
    let p = path.clone();
    let fail = fail_all;
    let stop = failed;
    let status = Arc::clone(&banner.state);
    std::thread::spawn(move || {
        if opened_rx.recv().is_err() {
            return;
        }
        let mut closed = false;
        let mut got: u64 = 0;
        let mut attempt: u32 = 0;
        let mut missing_since: Option<std::time::Instant> = None;
        loop {
            if stop.borrow().is_some() {
                return;
            }
            let tx = in_tx.clone();
            let before = got;
            info!(stream = %stream_id, from = got, attempt, "ssh: opening output stream");
            status.lock().unwrap().retries[1] = None;
            let attempted_at = attempt_time();
            let mut held = Vec::new();
            let r = d.stream_on_ready(
                &format!("{p}?from={got}"),
                |frame| {
                    held.extend_from_slice(&frame);
                    let Some(frame) = take_whole(&mut held) else {
                        return;
                    };
                    {
                        let mut s = status.lock().unwrap();
                        s.output_lost = false;
                        s.session_missing[1] = false;
                        s.last_response = Some(crate::ohttp::now());
                        s.retries[1] = None;
                    }
                    match decode_batch(&frame) {
                        Ok(ps) => {
                            for p in ps {
                                got += 1;
                                if matches!(p, Packet::Disconnect) {
                                    closed = true;
                                }
                                let _ = tx.send(p);
                            }
                        }
                        Err(e) => warn!(%e, "ssh: bad frame from the herd"),
                    }
                },
                || {
                    info!(stream = %stream_id, from = before, "ssh: output stream ready");
                    let mut s = status.lock().unwrap();
                    s.output_lost = false;
                    s.session_missing[1] = false;
                    s.last_response = Some(crate::ohttp::now());
                    s.retries[1] = None;
                },
            );
            if got > before {
                attempt = 0;
            }
            // A relay without a tunnel can return its dashboard fallback as
            // HTTP 200 while the replacement herd is starting. Once this
            // stream has received SSH packets, that is a transient outage.
            let restart_gap = matches!(r, Ok(404)) || (matches!(r, Ok(200)) && got > 0);
            if got > before {
                missing_since = None;
            }
            if restart_gap {
                missing_since.get_or_insert_with(std::time::Instant::now);
            } else {
                missing_since = None;
            }
            match &r {
                Ok(404 | 200)
                    if restart_gap
                        && missing_since.is_some_and(|t| t.elapsed() >= SSH_RESTART_GRACE) =>
                {
                    return fail("the herd lost the session")
                }
                Ok(410) => return fail("the herd lost the session"),
                Ok(_) if closed => return,
                Ok(200) if restart_gap => {}
                Ok(200) => return fail("the herd predates ssh support — update aih there"),
                Ok(s) => {
                    debug!(stream = %stream_id, from = got, s, attempt, "ssh: stream ended before close; re-attaching")
                }
                Err(e) => {
                    warn!(stream = %stream_id, from = got, %e, attempt, "ssh: stream failed; re-attaching")
                }
            }
            let delay = SSH_RETRY_DELAY;
            {
                let mut s = status.lock().unwrap();
                s.output_lost = true;
                s.session_missing[1] = restart_gap;
                // A successful stream's EOF is not a fresh herd response.
                // Its head/frames recorded their own receive times above.
                if matches!(r, Ok(code) if code != 200) {
                    s.last_response = Some(crate::ohttp::now());
                }
                let reason = match &r {
                    Err(e) => retry_reason("output", e),
                    Ok(code) => format!("output: stream ended before session closed (HTTP {code})"),
                };
                s.history.failed(attempted_at, reason);
                s.retries[1] = Some(std::time::Instant::now() + delay);
            }
            std::thread::sleep(delay);
            attempt = attempt.saturating_add(1);
        }
    });

    let mut config = russh::server::Config::default();
    config.keys.push(host_key()?);
    config.inactivity_timeout = None;
    config.auth_rejection_time = std::time::Duration::ZERO;
    let config = Arc::new(config);
    let bridge = Bridge {
        tx,
        chans: Arc::clone(&chans),
        pending: Arc::clone(&pending),
        handle: Arc::clone(&handle),
        next: 0,
        held: Vec::new(),
    };
    let mut running = russh::server::run_stream(config, io, bridge)
        .await
        .map_err(|e| err(format!("ssh handshake: {e}")))?;

    // Replay the herd's packets onto the session.
    let replay = tokio::spawn(async move {
        while let Some(p) = in_rx.recv().await {
            let h = handle.lock().unwrap().clone();
            let Some(h) = h else { continue };
            let chan = |n: u32| chans.lock().unwrap().get(&n).copied();
            match p {
                Packet::OpenConfirm { recipient, .. } => {
                    let r = pending.lock().unwrap().remove(&recipient);
                    if let Some(r) = r {
                        r.accept().await;
                    }
                }
                Packet::OpenFailure {
                    recipient,
                    reason,
                    desc,
                } => {
                    let r = pending.lock().unwrap().remove(&recipient);
                    if let Some(r) = r {
                        r.reject(russh::ChannelOpenFailure::Other {
                            code: reason,
                            reason: desc,
                        })
                        .await;
                    }
                    chans.lock().unwrap().remove(&recipient);
                }
                Packet::Data { recipient, data } => {
                    if let Some(c) = chan(recipient) {
                        let _ = h.data(c, data).await;
                    }
                }
                Packet::ExtendedData {
                    recipient,
                    code,
                    data,
                } => {
                    if let Some(c) = chan(recipient) {
                        let _ = h.extended_data(c, code, data).await;
                    }
                }
                Packet::Request {
                    recipient,
                    kind,
                    rest,
                    ..
                } if kind == "exit-status" => {
                    if let (Some(c), Ok(code)) = (chan(recipient), Reader(&rest).u32()) {
                        let _ = h.exit_status_request(c, code).await;
                    }
                }
                // A refused subsystem still owes its reply; anything else the
                // herd refused was already answered success here, so the
                // channel is torn down instead.
                Packet::Success { recipient } => {
                    if let Some(c) = chan(recipient) {
                        let _ = h.channel_success(c).await;
                    }
                }
                Packet::Failure { recipient } => {
                    if let Some(c) = chan(recipient) {
                        let _ = h.channel_failure(c).await;
                        let _ = h.exit_status_request(c, 255).await;
                        let _ = h.eof(c).await;
                        let _ = h.close(c).await;
                    }
                }
                Packet::Eof { recipient } => {
                    if let Some(c) = chan(recipient) {
                        let _ = h.eof(c).await;
                    }
                }
                Packet::Close { recipient } => {
                    if let Some(c) = chan(recipient) {
                        let _ = h.close(c).await;
                    }
                    chans.lock().unwrap().remove(&recipient);
                }
                Packet::Disconnect => break,
                _ => {}
            }
        }
    });

    let mut terminated = false;
    let r = tokio::select! {
        biased;
        _ = shutdown => {
            stopping.store(true, std::sync::atomic::Ordering::SeqCst);
            terminated = true;
            info!(stream = %shutdown_stream, "ssh: ProxyCommand stopping; notifying herd");
            Ok(())
        }
        _ = failure.changed() => {
            let why = failure.borrow().clone().unwrap_or_else(|| "connection failed".into());
            let h = running.handle();
            // Notify OpenSSH directly, even when no channel has opened yet.
            // Bound cleanup: another transport thread may still be inside a POST.
            let _ = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                let _ = h.disconnect(russh::Disconnect::ByApplication, why.clone(), "en".into()).await;
                let _ = (&mut running).await;
            }).await;
            Err(err(format!("ssh: {why}")))
        }
        r = &mut running => r.map_err(|e| err(format!("ssh session: {e}"))),
    };
    replay.abort();
    if failure.borrow().is_some() && !terminated {
        // There is no live herd session to notify. Do not join a worker that
        // may be waiting for a network timeout or retrying a failed POST.
        return r;
    }
    // The herd learns the session is over from us, not from a timeout: the
    // last packet posted is the disconnect, and the process waits for it.
    stopping.store(true, std::sync::atomic::Ordering::SeqCst);
    let _ = tx_end.send(Packet::Disconnect);
    drop(tx_end);
    if terminated {
        // OpenSSH sends SIGHUP to its ProxyCommand on ~. as well as closing
        // the pipes. Flush Disconnect so the herd releases this controller.
        // Bound the wait when detaching during a network outage.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        while !sender.is_finished() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        if !sender.is_finished() {
            debug!(stream = %shutdown_stream, "ssh: disconnect flush timed out");
            return r;
        }
    }
    let _ = sender.join();
    r?;
    Ok(())
}

// macOS can give new pipes as little as 512 bytes under pressure. OpenSSH
// and russh both write first, so drain stdin independently even while russh
// is flushing stdout. Bound read-ahead and keep the blocking read outside
// Tokio's pool: the proxy must be able to exit while OpenSSH still owns stdin.
#[cfg(any(target_os = "macos", test))]
fn proxy_input(
    mut input: impl std::io::Read + Send + 'static,
) -> std::io::Result<impl AsyncRead + Unpin + Send> {
    use tokio::io::AsyncWriteExt;

    // Dropping either endpoint of a duplex stream wakes the other on exit.
    let (reader, mut writer) = tokio::io::duplex(64 * 1024);
    let runtime = tokio::runtime::Handle::current();
    std::thread::Builder::new()
        .name("ssh-stdin".into())
        .spawn(move || {
            let mut buf = [0; 8192];
            loop {
                let n = match input.read(&mut buf) {
                    Ok(0) => return,
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        debug!(%e, "ssh: reading ProxyCommand stdin failed");
                        return;
                    }
                };
                if runtime.block_on(writer.write_all(&buf[..n])).is_err() {
                    return;
                }
            }
        })?;
    Ok(reader)
}

/// ProxyCommand mode: SSH on stdin/stdout.
pub fn run_connect(dial: Arc<Dial>) -> Result<()> {
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async {
        // Install before the handshake: OpenSSH owns this process's lifetime.
        #[cfg(unix)]
        let mut terminate = crate::shutdown::Signal::terminate()?;
        #[cfg(unix)]
        let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
        #[cfg(unix)]
        let shutdown = async {
            tokio::select! {
                _ = terminate.recv() => {},
                _ = hangup.recv() => {},
            }
        };
        #[cfg(not(unix))]
        let shutdown = std::future::pending();
        #[cfg(target_os = "macos")]
        let input = proxy_input(std::io::stdin())?;
        #[cfg(not(target_os = "macos"))]
        let input = tokio::io::stdin();
        bridge_until_shutdown(tokio::io::join(input, tokio::io::stdout()), dial, shutdown).await
    })
}

fn panes(dial: &Dial) -> Result<Vec<serde_json::Value>> {
    let (status, body) = dial.get("/api/panes")?;
    if status == 404 {
        return Err(err("the herd predates owned panes — update aih there"));
    }
    if status != 200 {
        return Err(err(format!("GET /api/panes: {status}")));
    }
    let v: serde_json::Value =
        serde_json::from_slice(&body).map_err(|e| err(format!("/api/panes: {e}")))?;
    Ok(v["panes"].as_array().cloned().unwrap_or_default())
}

/// `aih ssh <herd>` on a terminal: the kept shell the user picks to reattach,
/// or None for a new one. Exits when they quit the picker.
pub fn pick_pane(dial: &Dial) -> Result<Option<String>> {
    if !crate::pane_cli::interactive() {
        return Ok(None);
    }
    // A herd without owned panes still deserves a plain shell.
    let Ok(panes) = panes(dial) else {
        return Ok(None);
    };
    if panes.is_empty() {
        return Ok(None);
    }
    match crate::pane_cli::pick(&pane_rows(&panes))? {
        None => std::process::exit(0),
        Some(t) if t == "new" => Ok(None),
        Some(t) => Ok(Some(t)),
    }
}

fn pane_rows(panes: &[serde_json::Value]) -> Vec<crate::pane_cli::Row> {
    use crate::pane_cli::Row;
    let mut rows = vec![Row {
        tty: "new".into(),
        manager: String::new(),
        what: "start a new shell".into(),
    }];
    let mut panes: Vec<&serde_json::Value> = panes.iter().collect();
    panes.sort_by_key(|p| std::cmp::Reverse(p["pid"].as_i64().unwrap_or(0)));
    rows.extend(panes.iter().map(|p| Row {
        tty: p["tty"].as_str().unwrap_or("?").to_string(),
        manager: format!("pid {}", p["pid"]),
        what: p["title"].as_str().unwrap_or("").to_string(),
    }));
    rows
}

/// `aih ssh <herd> --attach` with no tty: the most recently started kept shell.
pub fn newest_pane(dial: &Dial) -> Result<String> {
    newest(&panes(dial)?)
        .ok_or_else(|| err("no shells kept on the herd — `aih ssh <herd>` starts one"))
}

fn newest(panes: &[serde_json::Value]) -> Option<String> {
    panes
        .iter()
        .max_by_key(|p| p["pid"].as_i64().unwrap_or(0))
        .and_then(|p| p["tty"].as_str())
        .map(str::to_string)
}

/// `aih ssh <herd> --list`: the shells the herd kept, one per line.
pub fn list_panes(dial: &Dial) -> Result<()> {
    let panes = panes(dial)?;
    if panes.is_empty() {
        crate::cli_println!("no shells kept on the herd — `aih ssh <herd>` starts one")?;
        return Ok(());
    }
    for p in panes {
        crate::cli_println!(
            "{:<10} pid {:<7} {}x{}  {}",
            crate::util::terminal_label(p["tty"].as_str().unwrap_or("?")),
            p["pid"],
            p["cols"],
            p["rows"],
            crate::util::terminal_label(p["title"].as_str().unwrap_or(""))
        )?;
    }
    Ok(())
}

/// `--listen`: plain TCP for tools that cannot take a ProxyCommand.
#[cfg(feature = "gateway")]
pub fn run_listen(addr: &str, dial: Arc<Dial>) -> Result<()> {
    let rt = tokio::runtime::Runtime::new()?;
    rt.block_on(async move {
        let l = tokio::net::TcpListener::bind(addr).await?;
        crate::cli_println!("{}", l.local_addr()?)?;
        loop {
            let (s, peer) = l.accept().await?;
            info!(%peer, "ssh: accepted");
            let d = Arc::clone(&dial);
            tokio::spawn(async move {
                if let Err(e) = bridge(s, d).await {
                    warn!(%e, %peer, "ssh: session ended with an error");
                }
            });
        }
    })
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn proxy_drains_small_writes_before_ssh_starts_reading() {
        use tokio::io::AsyncReadExt;
        struct Chunks(u8, Option<tokio::sync::oneshot::Sender<()>>);
        impl std::io::Read for Chunks {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                if self.0 == 160 {
                    self.1.take().unwrap().send(()).unwrap();
                }
                if self.0 == 0 {
                    return Ok(0);
                }
                self.0 -= 1;
                buf[..512].fill(self.0);
                Ok(512)
            }
        }
        let (sent, drained) = tokio::sync::oneshot::channel();
        // Read ahead 16 KiB before the first consumer read, then transfer
        // more than the buffer holds and check that EOF also propagates.
        let mut reader = super::proxy_input(Chunks(192, Some(sent))).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), drained)
            .await
            .unwrap()
            .unwrap();
        let mut bytes = Vec::new();
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            reader.read_to_end(&mut bytes),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(bytes.len(), 192 * 512);
        for (index, chunk) in bytes.chunks(512).enumerate() {
            assert_eq!(chunk, [191 - index as u8; 512]);
        }
    }

    #[cfg(unix)]
    #[test]
    fn formula_path_survives_keg_replacement_and_rejects_unrelated_links() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let opt = root.join("opt/aih");
        std::fs::create_dir(root.join("opt")).unwrap();
        for version in ["1", "2"] {
            let keg = root.join("Cellar/aih").join(version);
            std::fs::create_dir_all(keg.join("libexec")).unwrap();
            std::fs::create_dir(keg.join("bin")).unwrap();
            std::fs::write(keg.join("libexec/aih"), version).unwrap();
            symlink("../libexec/aih", keg.join("bin/aih")).unwrap();
        }
        let first = root.join("Cellar/aih/1/libexec/aih");
        symlink(root.join("Cellar/aih/1"), &opt).unwrap();
        let saved = super::persistent_client_path(first.clone());
        assert_eq!(saved, opt.join("bin/aih"));
        std::fs::remove_file(&opt).unwrap();
        symlink(root.join("Cellar/aih/2"), &opt).unwrap();
        assert_eq!(super::formula_path(&first), None);
        std::fs::remove_dir_all(root.join("Cellar/aih/1")).unwrap();
        assert_eq!(std::fs::read_to_string(saved).unwrap(), "2");
        assert_eq!(
            super::formula_path(&root.join("AIHerd.app/Contents/MacOS/aih")),
            None
        );
    }

    #[cfg(unix)]
    #[test]
    fn password_echo_rejects_invalid_terminal_before_reading() {
        assert!(super::PasswordEcho::disable(-1).is_err());
    }

    // Subprocess entry point for the fixture-owned PTYs in cli_gateway_edges.py.
    #[test]
    fn password_prompt_fixture() {
        if std::env::var_os("AIH_TEST_PASSWORD_PROMPT").is_none() {
            return;
        }
        let result = if std::env::var("AIH_TEST_PASSWORD_PROMPT").as_deref() == Ok("credentials") {
            super::prompt_vnc_credentials().map(|(user, password)| {
                assert_eq!(user, "fixture-user");
                password
            })
        } else {
            super::prompt_password("fixture password: ")
        };
        match result {
            Ok(password) => {
                assert_eq!(
                    password,
                    std::env::var("AIH_TEST_EXPECT_PASSWORD").unwrap_or_default()
                );
            }
            Err(error) => {
                let _ = crate::cli_eprintln!("{error}");
                std::process::exit(23);
            }
        }
    }

    #[test]
    fn pane_rows_offer_a_new_shell_before_the_newest_kept_one() {
        let panes = vec![
            serde_json::json!({"tty": "ttys003", "pid": 10, "title": "old"}),
            serde_json::json!({"tty": "ttys007", "pid": 42, "title": "vim"}),
        ];
        let rows = super::pane_rows(&panes);
        let ttys: Vec<&str> = rows.iter().map(|r| r.tty.as_str()).collect();
        assert_eq!(ttys, ["new", "ttys007", "ttys003"]);
        assert_eq!(rows[1].manager, "pid 42");
        assert_eq!(rows[1].what, "vim");
    }

    #[test]
    fn git_clone_detection_skips_global_option_values() {
        for (args, expected) in [
            (vec!["clone", "herd:repo"], Some(0)),
            (vec!["-C", "clone", "clone", "--bare", "herd:repo"], Some(2)),
            (vec!["-c", "alias.x=clone", "fetch"], None),
            (vec!["--git-dir", "clone", "status"], None),
            (
                vec!["-Cdir", "--config-env=a=b", "clone", "--", "herd:repo"],
                Some(2),
            ),
            (vec!["fetch", "clone"], None),
        ] {
            let args = args.into_iter().map(str::to_string).collect::<Vec<_>>();
            assert_eq!(super::git_clone_index(&args), expected);
        }
    }

    #[test]
    fn git_ssh_destination_skips_option_values() {
        for args in [
            vec![
                "-o",
                "SendEnv=GIT_PROTOCOL",
                "git@github.com",
                "git-upload-pack 'r'",
            ],
            vec!["-p", "22", "-4", "git@github.com", "git-upload-pack 'r'"],
            vec!["-oSendEnv=GIT_PROTOCOL", "--", "git@github.com"],
        ] {
            let args = args.into_iter().map(str::to_string).collect::<Vec<_>>();
            assert_eq!(super::git_ssh_host(&args).unwrap(), "github.com");
        }
        assert!(super::git_ssh_host(&["-p".into()]).is_err());
        assert!(super::git_ssh_host(&["-unknown".into(), "github.com".into()]).is_err());
    }

    #[test]
    fn proxy_token_falls_back_to_h_before_openssh_8_1() {
        let exe = std::path::Path::new("/aih");
        let token = |v: &str| {
            super::proxy_command_for(exe, v)
                .rsplit(' ')
                .next()
                .unwrap()
                .to_string()
        };
        // The banner selects the token. The local platform selects the quoting.
        #[cfg(unix)]
        let (name, host) = ("'%n'", "'%h'");
        #[cfg(windows)]
        let (name, host) = ("\"%n\"", "\"%h\"");
        assert_eq!(token("OpenSSH_10.5p1, LibreSSL 3.3.6"), name);
        assert_eq!(token("OpenSSH_for_Windows_9.5p2, LibreSSL 3.8.2"), name);
        assert_eq!(token("OpenSSH_8.1p1 Ubuntu"), name);
        assert_eq!(token("OpenSSH_8.0p1, OpenSSL 1.1.1k"), host);
        assert_eq!(token("OpenSSH_7.6p1 Ubuntu-4"), host);
        assert_eq!(token(""), host);
    }

    #[cfg(unix)]
    #[test]
    fn herd_name_survives_an_ssh_config_alias_of_the_same_name() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let proxy = dir.path().join("proxy");
        let capture = dir.path().join("args");
        let config = dir.path().join("config");
        std::fs::write(
            &proxy,
            format!(
                "#!/bin/sh\nprintf '%s\\n' \"$@\" > '{}'\nexit 1\n",
                capture.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&proxy, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(
            &config,
            "Host myherd\n  HostName 192.0.2.7\n  ProxyJump bastion.invalid\n",
        )
        .unwrap();
        let status = std::process::Command::new("ssh")
            .arg("-F")
            .arg(&config)
            .args(["-o", "BatchMode=yes", "-o"])
            .arg(format!(
                "ProxyCommand={}",
                super::named_herd_proxy_command(&proxy)
            ))
            .arg("user@myherd")
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(!status.success());
        assert_eq!(
            std::fs::read_to_string(&capture).unwrap(),
            "ssh\n-c\nmyherd\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn git_ssh_command_preserves_shell_arguments() {
        let opts = vec![
            "-o".into(),
            "ProxyCommand='/some path/aih' ssh -c '%n'".into(),
            format!(
                "UserKnownHostsFile={}",
                super::ssh_config_quote("/a'b/$literal/`literal`/hosts")
            ),
            "Windows path=C:\\Program Files\\AIHerd\\aih.exe".into(),
        ];
        // Override ssh with a shell function to inspect exactly what Git's
        // shell passes, without running any transport or expanding literals.
        let script = format!(
            "ssh() {{ printf '%s\\0' \"$@\"; }}; {}",
            super::git_shell_command(&[vec!["ssh".into()], opts.clone()].concat())
        );
        let output = std::process::Command::new("sh")
            .args(["-c", &script])
            .output()
            .unwrap();
        assert!(output.status.success());
        let expected = opts;
        assert_eq!(
            output.stdout,
            format!("{}\0", expected.join("\0")).as_bytes()
        );
    }

    #[cfg(unix)]
    #[test]
    fn rsync_remote_shell_preserves_quotes_spaces_and_backslashes() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("mock 'remote' shell");
        let capture = dir.path().join("args");
        std::fs::write(
            &script,
            "#!/bin/sh\nprintf '%s\\0' \"$@\" > \"$AIH_TEST_ARGS\"\nexit 1\n",
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        let args = vec![
            script.to_string_lossy().into_owned(),
            "-o".into(),
            "ProxyCommand='/a path/\"aih\"' ssh -c '%n'".into(),
            format!(
                "UserKnownHostsFile={}",
                super::ssh_config_quote("/a path/'\"/hosts")
            ),
            r"C:\Program Files\AIHerd".into(),
        ];
        let result = std::process::Command::new("rsync")
            .args([
                "--dry-run",
                "-e",
                &super::rsync_shell_command(&args),
                "example.test:repo",
            ])
            .arg(dir.path().join("destination"))
            .env("AIH_TEST_ARGS", &capture)
            .output();
        let output = match result {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            other => other.unwrap(),
        };
        assert!(!output.status.success());
        let received = std::fs::read(&capture).unwrap();
        let fields: Vec<_> = received.split(|b| *b == 0).collect();
        for (received, expected) in fields.iter().zip(&args[1..]) {
            assert_eq!(*received, expected.as_bytes());
        }
        assert_eq!(fields[args.len() - 1], b"example.test");
        assert!(!dir.path().join("destination").exists());
    }

    #[test]
    fn vnc_forward_child_fixture() {
        if std::env::var_os("AIH_TEST_VNC_FORWARD_CHILD").is_none() {
            return;
        }
        use std::io::Read;
        std::io::stdin().read_to_end(&mut Vec::new()).unwrap();
        std::process::exit(0);
    }

    #[test]
    fn vnc_forward_reaps_child_and_closes_pipes_on_output_failure_and_timeout() {
        use std::io::Read;
        use std::process::Stdio;
        use std::time::Duration;

        for output_failure in [true, false] {
            // A private direct subprocess stands in for SSH. No relay, saved
            // herd, shell, GUI launcher or actual SSH process is involved.
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "ssh_client::tests::vnc_forward_child_fixture",
                    "--nocapture",
                ])
                .env("AIH_TEST_VNC_FORWARD_CHILD", "1")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let id = child.id();
            // Keep stdin open outside Child, so accidentally dropping Child
            // alone cannot make the helper exit and hide an ownership leak.
            let keep_running = child.stdin.take().unwrap();
            let mut output = child.stdout.take().unwrap();
            let (tx, rx) = std::sync::mpsc::channel();
            let reader = std::thread::spawn(move || {
                let mut bytes = Vec::new();
                let _ = tx.send(output.read_to_end(&mut bytes));
            });
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            // A listening loopback socket represents a ready forward; closing
            // it represents a forward that never appeared.
            let listener = output_failure.then_some(listener);
            let result = super::wait_vnc_forward(child, addr, Duration::ZERO, || {
                assert!(
                    output_failure,
                    "a missing forward must never publish its URL"
                );
                Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe).into())
            });
            drop(listener);
            let eof = rx.recv_timeout(Duration::from_secs(3));
            // Even a regression must release the helper's lifetime pipe.
            drop(keep_running);
            reader.join().unwrap();
            assert!(
                eof.is_ok_and(|read| read.is_ok()),
                "SSH output remained open"
            );
            if output_failure {
                assert!(matches!(result, Err(crate::error::AppError::Io(e))
                    if e.kind() == std::io::ErrorKind::BrokenPipe));
            } else {
                assert!(result.unwrap_err().to_string().contains("never came up"));
            }
            #[cfg(unix)]
            {
                let mut status = 0;
                assert_eq!(
                    unsafe { libc::waitpid(id as libc::pid_t, &mut status, libc::WNOHANG) },
                    -1
                );
                assert_eq!(
                    std::io::Error::last_os_error().raw_os_error(),
                    Some(libc::ECHILD),
                    "owned SSH child must already be reaped"
                );
            }
            #[cfg(windows)]
            let _ = id; // Pipe EOF proves termination; Child drop closes its process handle.
        }
    }

    // Run the stop-sensitive code in a subprocess: stopping the test runner
    // would also freeze unrelated tests and their watchdogs.
    #[cfg(unix)]
    #[test]
    fn ssh_suspend_subprocess() {
        if std::env::var_os("AIH_TEST_SSH_SUSPEND").is_none() {
            return;
        }
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "kill -TSTP $$; kill -STOP $$; exit 7"])
            .spawn()
            .unwrap();
        assert_eq!(super::wait_for_ssh(&mut child).unwrap().code(), Some(7));
    }

    #[cfg(unix)]
    #[test]
    fn ssh_wrapper_stops_and_resumes_with_its_child() {
        use std::os::unix::process::CommandExt;
        use std::time::{Duration, Instant};

        struct Job(std::process::Child);
        impl Drop for Job {
            fn drop(&mut self) {
                // A failed assertion must also clean up a stopped grandchild.
                unsafe { libc::kill(-(self.0.id() as libc::pid_t), libc::SIGKILL) };
                let _ = self.0.wait();
            }
        }
        let job = Job(std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "ssh_client::tests::ssh_suspend_subprocess",
                "--nocapture",
            ])
            .env("AIH_TEST_SSH_SUSPEND", "1")
            .process_group(0)
            .spawn()
            .unwrap());
        let pid = job.0.id() as libc::pid_t;
        let deadline = Instant::now() + Duration::from_secs(15);
        let mut stops = 0;
        loop {
            assert!(
                Instant::now() < deadline,
                "SSH wrapper stop/resume timed out"
            );
            let mut status = 0;
            let result =
                unsafe { libc::waitpid(pid, &mut status, libc::WUNTRACED | libc::WNOHANG) };
            assert!(result >= 0, "waitpid: {}", std::io::Error::last_os_error());
            if result == 0 {
                std::thread::sleep(Duration::from_millis(10));
                continue;
            }
            if libc::WIFSTOPPED(status) {
                stops += 1;
                assert_eq!(libc::WSTOPSIG(status), libc::SIGSTOP);
                // Resume only the wrapper; it must resume SSH itself.
                assert_eq!(unsafe { libc::kill(pid, libc::SIGCONT) }, 0);
            } else {
                assert!(libc::WIFEXITED(status));
                assert_eq!(libc::WEXITSTATUS(status), 0);
                assert_eq!(stops, 2);
                break;
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn ssh_wait_preserves_signal_exit_status() {
        use std::os::unix::process::ExitStatusExt;
        let mut child = std::process::Command::new("/bin/sh")
            .args(["-c", "kill -TERM $$"])
            .spawn()
            .unwrap();
        let status = super::wait_for_ssh(&mut child).unwrap();
        assert_eq!(status.signal(), Some(libc::SIGTERM));
        assert_eq!(super::child_exit_code(status), 128 + libc::SIGTERM);
        assert_eq!(
            super::child_exit_code(std::process::ExitStatus::from_raw(7 << 8)),
            7
        );
        assert_eq!(
            super::child_exit_code(std::process::ExitStatus::from_raw(libc::SIGINT)),
            130
        );
    }

    #[cfg(windows)]
    #[test]
    fn ssh_wait_preserves_windows_exit_status() {
        use std::os::windows::process::ExitStatusExt;
        let mut child = std::process::Command::new("cmd.exe")
            .args(["/D", "/C", "exit 7"])
            .spawn()
            .unwrap();
        let status = super::wait_for_ssh(&mut child).unwrap();
        assert_eq!(status.code(), Some(7));
        assert_eq!(super::child_exit_code(status), 7);
        assert_eq!(
            super::child_exit_code(std::process::ExitStatus::from_raw(19)),
            19
        );
    }

    #[test]
    fn bare_attach_picks_the_newest_kept_shell() {
        let panes = [
            serde_json::json!({"tty":"ttys003","pid":900}),
            serde_json::json!({"tty":"ttys007","pid":1200}),
            serde_json::json!({"tty":"ttys005","pid":1100}),
        ];
        assert_eq!(newest(&panes).as_deref(), Some("ttys007"));
        assert_eq!(newest(&[]), None);
    }
    #[test]
    fn vnc_prompts_for_apple_and_legacy_herds_but_not_gnome() {
        use serde_json::json;
        for status in [
            json!({"armed":false}),
            json!({"backend":"apple-vnc"}),
            json!({"backend":"apple-vnc","requires_credentials":true}),
        ] {
            let request = vnc_enable_request(&status, true, false, || {
                Ok((" alice ".into(), "test password".into()))
            })
            .unwrap()
            .unwrap();
            assert_eq!(request, json!({"user":"alice","password":"test password"}));
        }
        for status in [
            json!({"backend":"gnome-mutter"}),
            json!({"backend":"gnome-mutter","requires_credentials":false}),
            json!({"requires_credentials":false}),
        ] {
            for explicit in [false, true] {
                let request = vnc_enable_request(&status, true, explicit, || {
                    panic!("credential-free backend must never prompt")
                })
                .unwrap()
                .unwrap();
                assert_eq!(request, json!({}));
            }
        }
    }

    #[test]
    fn vnc_noninteractive_errors_identify_the_required_enable_command() {
        use serde_json::json;
        let apple = vnc_enable_request(&json!({"backend":"apple-vnc"}), false, true, || {
            panic!("cannot prompt without a terminal")
        })
        .unwrap_err()
        .to_string();
        assert!(apple.contains("--enable -u <user> --password-stdin"));
        let gnome = json!({"backend":"gnome-mutter"});
        let error = vnc_enable_request(&gnome, false, false, || {
            panic!("cannot prompt without a terminal")
        })
        .unwrap_err()
        .to_string();
        assert!(error.contains("--enable`"));
        assert!(!error.contains("password"));
        assert_eq!(
            vnc_enable_request(&gnome, false, true, || panic!(
                "explicit GNOME enable needs no credentials"
            ))
            .unwrap(),
            Some(json!({}))
        );
    }

    #[test]
    fn vnc_armed_unavailable_unknown_and_cancelled_do_not_leak_credentials() {
        use serde_json::json;
        assert_eq!(
            vnc_enable_request(&json!({"armed":true}), true, false, || panic!(
                "already armed"
            ))
            .unwrap(),
            None
        );
        let unavailable = vnc_enable_request(
            &json!({"available":false,"reason":"helper missing"}),
            true,
            false,
            || panic!("unavailable backend"),
        )
        .unwrap_err()
        .to_string();
        assert!(unavailable.contains("helper missing"));
        for status in [
            json!({"backend":"unknown"}),
            json!({"requires_credentials":"false"}),
        ] {
            assert!(
                vnc_enable_request(&status, true, false, || panic!("unsupported backend")).is_err()
            );
        }
        assert!(
            vnc_enable_request(&json!({"backend":"apple-vnc"}), true, false, || Ok((
                " ".into(),
                "unused".into()
            )))
            .unwrap_err()
            .to_string()
            .contains("cancelled")
        );
    }

    /// The local stream's own reassembly: hyper hands over read boundaries,
    /// not the herd's packet boundaries, and a cut packet is an error to
    /// `decode_batch` rather than a short batch.
    #[test]
    fn whole_packets_only_come_out_of_a_split_chunk() {
        let one = encode(&Packet::Data {
            recipient: 1,
            data: vec![7u8; 300],
        });
        let mut held = Vec::new();

        // Split length prefixes and split packet bodies are both retained.
        held.extend_from_slice(&one[..2]);
        assert!(take_whole(&mut held).is_none());
        held.extend_from_slice(&one[2..4]);
        assert!(take_whole(&mut held).is_none());
        held.extend_from_slice(&one[4..10]);
        assert!(take_whole(&mut held).is_none());
        assert_eq!(held.len(), 10);

        // The rest of it, plus the head of the next: one packet, remainder kept.
        held.extend_from_slice(&one[10..]);
        held.extend_from_slice(&one[..5]);
        let out = take_whole(&mut held).expect("the complete packet");
        assert_eq!(out, one);
        assert_eq!(held.len(), 5);
        assert_eq!(decode_batch(&out).unwrap().len(), 1);

        // Two whole ones arriving together come out as one batch.
        held.clear();
        held.extend_from_slice(&one);
        held.extend_from_slice(&one);
        let out = take_whole(&mut held).expect("both packets");
        assert_eq!(decode_batch(&out).unwrap().len(), 2);
        assert!(held.is_empty());
    }

    use super::*;

    #[test]
    fn retry_banner_tracks_failure_history_and_countdown() {
        let now = std::time::Instant::now();
        let mut status = TransportStatus {
            input_lost: true,
            ..Default::default()
        };
        status
            .history
            .failed("12:30:01 local".into(), "input: timed out".into());
        status
            .history
            .failed("12:30:03 local".into(), "input: timed out".into());
        status
            .history
            .failed("12:30:05 local".into(), "output: connection refused".into());
        status.retries[0] = Some(now + std::time::Duration::from_secs(2));
        let message = status.message(now).unwrap();
        assert!(message.contains("Failed attempts: 3 · last 12:30:05 local"));
        assert!(message.contains("SSH connection interrupted; cause unknown"));
        assert!(message.contains("Retry: input in 2.0s · output ready"));
        assert_eq!(message.lines().count(), 5);
        assert!(status
            .message(now + std::time::Duration::from_secs(1))
            .unwrap()
            .contains("Retry: input in 1.0s"));
        assert!(status
            .message(now + std::time::Duration::from_secs(2))
            .unwrap()
            .contains("in progress"));
        status.input_lost = false;
        assert!(status.message(now).is_none());
        assert!(status.history.last.is_none());
        assert_eq!(status.history.previous_count, 0);
    }

    #[test]
    fn retry_banner_bounds_history_and_removes_terminal_controls() {
        let mut history = RetryHistory::default();
        for i in 0..10 {
            history.failed("12:30:01 local".into(), format!("error {i}\n\x1b[2J"));
        }
        assert_eq!(history.previous_count, 9);
        assert_eq!(history.previous_reasons.len(), 3);
        assert!(!history.lines().contains('\x1b'));
        assert_eq!(history.lines().lines().count(), 3);
        assert_eq!(
            retry_reason(
                "input",
                &"relay: https://example.test: timed out reading response"
            ),
            "input: timed out reading response"
        );
    }

    #[test]
    fn retry_banner_keeps_one_reason_across_directions_and_distinguishes_session_loss() {
        let now = std::time::Instant::now();
        let mut status = TransportStatus {
            input_lost: true,
            output_lost: true,
            diagnosis: crate::relay_client::diagnostics::Snapshot {
                reason: Some("Relay reports no route to this herd".into()),
                ..Default::default()
            },
            ..Default::default()
        };
        for direction in ["input", "output", "input", "output"] {
            status
                .history
                .failed("12:30:05 local".into(), format!("{direction}: HTTP 404"));
            let message = status.message(now).unwrap();
            assert_eq!(
                message.lines().nth(1),
                Some("Relay reports no route to this herd")
            );
            assert!(!message.contains("HTTP 404"));
            assert_eq!(message.lines().count(), 5);
        }
        status.session_missing[0] = true;
        assert!(status
            .message(now)
            .unwrap()
            .contains("Herd is reachable, but this SSH session is unavailable"));
        status.session_missing[0] = false;
        status.input_lost = false;
        assert!(status
            .message(now)
            .unwrap()
            .contains("input ready · output in progress"));
        status.output_lost = false;
        assert!(status.message(now).is_none());
        assert!(status.history.last.is_none());
    }

    #[test]
    fn ssh_options_go_before_the_destination_and_the_command_after() {
        let args: Vec<String> = ["-t", "-p", "22", "-o", "A=b", "htop", "-x"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let (opts, cmd) = split_ssh_args(&args);
        assert_eq!(opts, ["-t", "-p", "22", "-o", "A=b"]);
        assert_eq!(cmd, ["htop", "-x"]);
        let (opts, cmd) = split_ssh_args(&["--".to_string(), "-v".to_string()]);
        assert!(opts.is_empty());
        assert_eq!(cmd, ["-v"]);
    }

    #[test]
    fn ssh_bundled_options_keep_their_values_before_the_destination() {
        for (input, expected_opts, expected_cmd) in [
            (
                vec!["-vp", "2222", "printf", "%s", "ok"],
                vec!["-vp", "2222"],
                vec!["printf", "%s", "ok"],
            ),
            (
                vec!["-vp2222", "echo", "ok"],
                vec!["-vp2222"],
                vec!["echo", "ok"],
            ),
            (
                vec!["-vvto", "SendEnv=LANG", "--", "-x"],
                vec!["-vvto", "SendEnv=LANG"],
                vec!["-x"],
            ),
            (vec!["-P", "tag", "echo"], vec!["-P", "tag"], vec!["echo"]),
            (vec!["-", "literal"], vec![], vec!["-", "literal"]),
        ] {
            let args = input.into_iter().map(str::to_string).collect::<Vec<_>>();
            let (opts, cmd) = split_ssh_args(&args);
            assert_eq!(opts, expected_opts);
            assert_eq!(cmd, expected_cmd);
        }
    }

    #[test]
    fn ssh_interactive_flags_do_not_read_option_values() {
        for (input, expected) in [
            (vec!["-vN"], false),
            (vec!["-vT"], false),
            (vec!["-vo", "SendEnv=N", "-t"], true),
            (vec!["-oSendEnv=T", "-t"], true),
            (vec!["-L", "1234:host:22", "-vN"], false),
        ] {
            let opts = input.into_iter().map(str::to_string).collect::<Vec<_>>();
            assert_eq!(ssh_interactive_session(&opts), expected);
        }
    }

    #[cfg(unix)]
    #[test]
    fn openssh_known_hosts_path_is_one_config_argument() {
        // An unquoted path becomes over 32 separate paths and OpenSSH rejects
        // it. -G parses configuration only; no socket or SSH session is opened.
        let path = format!("/tmp/{}hosts", "with spaces ".repeat(40));
        let output = std::process::Command::new("ssh")
            .args([
                "-G",
                "-F",
                "/dev/null",
                "-o",
                &format!("UserKnownHostsFile={}", ssh_config_quote(&path)),
                "example.test",
            ])
            .output();
        let output = match output {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return,
            other => other.unwrap(),
        };
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout)
            .contains(&format!("userknownhostsfile {path}\n")));
    }

    struct TrustAll;

    impl russh::client::Handler for TrustAll {
        type Error = russh::Error;

        async fn check_server_key(
            &mut self,
            _: &russh::keys::PublicKeyOrCertificate,
        ) -> std::result::Result<bool, Self::Error> {
            Ok(true)
        }
    }

    #[tokio::test]
    async fn a_session_forwards_past_russh_channel_buffer() {
        let dir = std::env::temp_dir().join(format!("aih-bridge-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let key = dir.join("host");
        let _ = std::fs::remove_file(&key);
        assert!(std::process::Command::new("ssh-keygen")
            .args(["-q", "-t", "ed25519", "-N", "", "-f"])
            .arg(&key)
            .status()
            .unwrap()
            .success());
        let mut config = russh::server::Config::default();
        config
            .keys
            .push(russh::keys::load_secret_key(&key, None).unwrap());
        let _ = std::fs::remove_dir_all(&dir);

        let (tx, mut rx) = mpsc::unbounded_channel();
        let bridge = Bridge {
            tx,
            chans: Arc::default(),
            pending: Arc::default(),
            handle: Arc::default(),
            next: 0,
            held: Vec::new(),
        };
        let (server_io, client_io) = tokio::io::duplex(1 << 16);
        let server = tokio::spawn(async move {
            russh::server::run_stream(Arc::new(config), server_io, bridge)
                .await
                .unwrap()
                .await
        });
        let mut client = russh::client::connect_stream(
            Arc::new(russh::client::Config::default()),
            client_io,
            TrustAll,
        )
        .await
        .unwrap();
        assert!(client.authenticate_none("aih").await.unwrap().success());
        let chan = client.channel_open_session().await.unwrap();

        const N: usize = 150;
        for _ in 0..N {
            chan.data_bytes(&b"x"[..]).await.unwrap();
        }
        let mut got = 0;
        while got < N {
            let p = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
                .await
                .unwrap_or_else(|_| panic!("stalled after {got} of {N} data packets"))
                .unwrap();
            if matches!(p, Packet::Data { .. }) {
                got += 1;
            }
        }
        server.abort();
    }
}

#[cfg(windows)]
fn wait_for_ssh(child: &mut std::process::Child) -> std::io::Result<std::process::ExitStatus> {
    child.wait()
}

/// Windows OpenSSH starts ProxyCommand with Windows command-line quoting.
#[cfg(windows)]
fn shell_quote(s: &str) -> String {
    let mut result = String::from("\"");
    let mut slashes = 0;
    for c in s.chars() {
        if c == '\\' {
            slashes += 1;
            continue;
        }
        if c == '"' {
            result.extend(std::iter::repeat_n('\\', slashes * 2 + 1));
        } else {
            result.extend(std::iter::repeat_n('\\', slashes));
        }
        slashes = 0;
        result.push(c);
    }
    result.extend(std::iter::repeat_n('\\', slashes * 2));
    result.push('"');
    result
}
