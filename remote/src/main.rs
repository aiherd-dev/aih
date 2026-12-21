mod cli;
mod client_args;
mod client_commands;
mod client_log;

use aih::client::{self, Target};
use aih::error::{AppError, Result};
use aih::http_backend::{PairRequestJson, CODE_TTL_MS};
use cli::{Command, InviteArgs, JoinArgs, RemoteCmd, TrafficArgs, VncProxyArgs};
use client_commands::{read_password_stdin, run_connection, run_pane, run_rdp, run_ssh, run_vnc};
use colored::Colorize;
use serde_json::Value;
use std::time::Duration;

fn main() {
    // Only the separately packaged CLI may create credentials without a
    // verified app peer. A detached copy of the bundled CLI must still fail.
    #[cfg(target_os = "macos")]
    if option_env!("AIH_MAC_CLI") == Some("standalone") {
        aih::credentials::enable_standalone_cli();
    }
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("__git-ssh")) {
        // Git's SSH adapter must keep stdout available for the Git protocol.
        if let Err(e) = aih::ssh_client::run_git_ssh(&std::env::args().skip(2).collect::<Vec<_>>())
        {
            aih::cli_output::report_error(format_args!("aih git: {e}"));
            std::process::exit(1);
        }
        return;
    }
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("__ui-bridge")) {
        // Private framed client IPC must never enter gateway initialization,
        // emit CLI diagnostics containing links, or default to `serve`.
        if aih::ui_bridge::run().is_err() {
            aih::cli_output::report_error("Native transport closed.");
            std::process::exit(1);
        }
        return;
    }
    #[cfg(windows)]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("__ssh-guardian")) {
        let pipe = std::env::args().nth(2).unwrap_or_default();
        if let Err(e) = aih::ssh_guardian::run(&pipe) {
            aih::cli_output::report_error(format_args!("SSH guardian: {e}"));
            std::process::exit(1);
        }
        return;
    }
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("__talk-worker")) {
        std::process::exit(if aih::talk::worker::run().is_ok() {
            0
        } else {
            1
        });
    }
    #[cfg(unix)]
    if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("__share-worker")) {
        let args: Vec<_> = std::env::args_os().collect();
        let ok = args.len() == 4
            && aih::share::worker::run(
                std::path::Path::new(&args[2]),
                args[3].to_string_lossy().into(),
            )
            .is_ok();
        std::process::exit(if ok { 0 } else { 1 });
    }
    #[cfg(target_os = "linux")]
    unsafe {
        libc::umask(0o077);
    }
    if let Err(e) = run() {
        // Errors can contain user URLs or upstream response bodies. Keep their
        // full diagnostic on stderr, outside the payload-free transport log.
        let code = aih::cli_output::exit_code(&e);
        if code != 0 {
            tracing::error!("command failed; see stderr for the diagnostic");
            aih::cli_output::report_error(&e);
        }
        std::process::exit(code);
    }
}

fn run() -> Result<()> {
    let args = cli::parse_cli(std::env::args_os());
    if let Some(path) = &args.swarm {
        std::env::set_var("AIHERD_SWARM", path);
    }
    // Status skips gateway initialization. A remote probe still uses the selected swarm.
    if let Some(Command::Status {
        socket,
        remote,
        json,
    }) = &args.command
    {
        return run_status(socket, remote.as_deref(), *json);
    }
    let diagnostic_mode = match &args.command {
        Some(Command::Ssh(ssh)) => Some(if ssh.client.connect {
            "connect"
        } else if ssh.listen.is_some() {
            "listen"
        } else {
            "wrapper"
        }),
        Some(Command::Rdp(_)) => Some("rdp"),
        Some(Command::Vnc(_)) => Some("vnc"),
        Some(Command::VncProxy(_)) => Some("vnc-proxy"),
        Some(Command::Scp(_)) => Some("scp"),
        Some(Command::Rsync(_)) => Some("rsync"),
        Some(Command::Git(_)) => Some("git"),
        Some(Command::Connection(_)) => Some("connection"),
        Some(Command::Expose(_)) => Some("expose"),
        Some(
            Command::Remote { .. }
            | Command::Pane {
                remote: Some(_), ..
            },
        ) => Some("pane"),
        _ => None,
    };
    if let Some(mode) = diagnostic_mode {
        client_log::init(mode);
    }
    // The sidecar must parse its own help before gateway configuration is
    // loaded. Help remains available even when a selected swarm is broken.
    // It still decides whether a trailing --help belongs to an agent instead.
    if let Some(Command::External(argv)) = &args.command {
        if argv.first().is_some_and(|arg| arg == "help")
            || argv.iter().any(|arg| arg == "--help" || arg == "-h")
        {
            return exec_sidecar(argv.clone());
        }
    }
    #[cfg_attr(not(target_os = "linux"), allow(unused_variables))]
    let swarm = aih_swarm::selected()
        .map_err(|e| AppError::HttpError(format!("invalid initial swarm: {e}")))?;
    #[cfg(target_os = "linux")]
    if swarm.is_none() {
        aih::migration::import()?;
    }
    match args.command.unwrap_or(Command::Serve(args.serve)) {
        Command::OrgRelay { command } => {
            let profile = swarm.filter(|s| s.pinned()).ok_or_else(|| {
                AppError::Client("org-relay requires a private organization profile".into())
            })?;
            match command {
                cli::OrgRelayCmd::Set { origin } => aih::org_relay::set(profile, &origin),
                cli::OrgRelayCmd::Reset => aih::org_relay::reset(profile),
                cli::OrgRelayCmd::Show => Ok(()),
            }
            .map_err(AppError::Client)?;
            let origins = aih::org_relay::configured(profile)
                .map_err(AppError::Client)?
                .map(|o| vec![o])
                .unwrap_or_else(|| profile.genesis.bootstrap.clone());
            for origin in origins {
                aih::cli_println!("{origin}")?;
            }
            Ok(())
        }
        Command::Status {
            socket,
            remote,
            json,
        } => run_status(&socket, remote.as_deref(), json),
        Command::Login { link: true, .. } => {
            aih_auth::client::open_account(aih_auth::client::ISSUER)
                .map_err(|e| AppError::HttpError(e.to_string()))
        }
        Command::Login {
            socket,
            status,
            again,
            ..
        } => {
            let rt = tokio::runtime::Runtime::new()?;
            if let Some(socket) = socket {
                return rt.block_on(gateway_login(&socket, status));
            }
            if !again && cfg!(windows) {
                return rt.block_on(gateway_login(&aih::web::default_socket_path(), status));
            }
            // A standalone login only saves credentials. Let an existing gateway
            // handle sign-in so that it also starts the relay on a fresh install.
            #[cfg(unix)]
            if !status
                && !again
                && swarm.is_none()
                && std::env::var_os("AIH_AUTH_CLIENT_DIR").is_none()
                && std::env::var("AIHERD_HERD_TYPE").as_deref() != Ok("scratch")
            {
                let socket = aih::web::default_socket_path();
                if rt.block_on(try_default_login(&socket))? {
                    return Ok(());
                }
            }
            let dir = aih_auth::client::default_dir();
            if status || (!again && aih_auth::client::read(&dir).is_ok()) {
                let description = rt.block_on(aih_auth::client::status(&dir));
                aih::cli_println!("{description}")?;
                return Ok(());
            }
            let result = if again {
                rt.block_on(aih_auth::client::relogin(aih_auth::client::ISSUER, &dir))
            } else {
                rt.block_on(aih_auth::client::login(aih_auth::client::ISSUER, &dir))
            };
            result.map_err(|e| AppError::HttpError(e.to_string()))
        }
        Command::Logout => tokio::runtime::Runtime::new()
            .map_err(|e| AppError::HttpError(e.to_string()))?
            .block_on(aih_auth::client::logout(&aih_auth::client::default_dir()))
            .map_err(|e| AppError::HttpError(e.to_string())),
        #[cfg(target_os = "linux")]
        Command::InstallSystemd { now, force } => aih::user_service::install(now, force),
        #[cfg(target_os = "macos")]
        Command::InstallLaunchd {
            force,
            label,
            socket,
            no_terminal,
        } => aih::launchd_service::install(aih::launchd_service::Options {
            force,
            label,
            socket,
            no_terminal,
        }),
        #[cfg(target_os = "macos")]
        Command::UninstallLaunchd { label } => aih::launchd_service::uninstall(label),
        Command::Invite(args) => run_invite(args),
        Command::Join(args) => run_join(args),
        Command::Pair { remote } => run_join(JoinArgs {
            pair: true,
            socket: None,
            remote,
        }),
        Command::Traffic(args) => run_traffic(args),
        Command::Ssh(args) => run_ssh(args.client, args.local, args.listen, true),
        Command::Vnc(v) => run_vnc(v),
        Command::Rdp(r) => run_rdp(r),
        Command::VncTunnel(v) => {
            aih::ssh_client::run_vnc_tunnel(v.herd.as_deref(), v.port, v.no_open)
        }
        Command::VncProxy(a) => run_vnc_proxy(a),
        Command::Scp(t) => aih::ssh_client::run_tool("scp", &t.args),
        Command::Rsync(t) => aih::ssh_client::run_tool("rsync", &t.args),
        Command::Git(t) => aih::ssh_client::run_tool("git", &t.args),
        Command::Pane {
            args,
            local,
            remote: None,
        } => run_pane(aih::relay_client::Dial::local(&local)?, &args),
        Command::Pane {
            args,
            remote: Some(name),
            ..
        }
        | Command::Remote {
            name,
            command: RemoteCmd::Pane(args),
        } => {
            let creds = aih::relay_client::resolve(Some(&name), None, None, None)?;
            run_pane(aih::relay_client::Dial::new(creds), &args)
        }
        Command::Connection(cmd) => run_connection(cmd, "aih"),
        Command::Bug { note } => {
            if aih_swarm::private() {
                return Err(AppError::Client(
                    "public bug reports are off in a private herd".into(),
                ));
            }
            if let Some(n) = note.as_deref().map(str::trim).filter(|n| !n.is_empty()) {
                aih::cli_println!(
                    "What the user typed into the 🐞 button, in their words:\n\n    {n}\n"
                )?;
            }
            aih::cli_println!(
                "Report issues at https://github.com/aiherd-dev/aih/issues. Remove credentials, links and personal data first."
            )?;
            Ok(())
        }
        Command::Serve(s) => run_serve(s),
        #[cfg(unix)]
        Command::Share(s) => run_share(s),
        Command::Expose(args) => run_expose(args),
        Command::Talk(args) => run_talk(args),
        #[cfg(windows)]
        Command::Service(args) => aih::windows_service::run(args),
        Command::External(argv) => exec_sidecar(argv),
    }
}

#[cfg(unix)]
async fn try_default_login(socket: &str) -> Result<bool> {
    let state = aih::status::probe(socket).await;
    match state.running {
        Some(false) => Ok(false),
        Some(true) => gateway_login(socket, false).await.map(|()| true),
        None => Err(AppError::Client(format!(
            "cannot check the local gateway at {socket}: {}",
            state.error.as_deref().unwrap_or("unknown error")
        ))),
    }
}

async fn gateway_login(socket: &str, status: bool) -> Result<()> {
    let target = Target::parse(socket);
    if status {
        let state: Value = client::get_json(&target, "/api/relay").await?;
        aih::cli_println!("{}", serde_json::to_string_pretty(&state).unwrap())?;
        return Ok(());
    }
    let _: Value = client::post_json(&target, "/api/relay/login").await?;
    for _ in 0..60 {
        let state: Value = client::get_json(&target, "/api/relay").await?;
        // A headless gateway may report a browser-launch error alongside
        // a valid device link that can still be opened on another machine.
        if let Some(url) = state["sign_in_url"].as_str() {
            aih::cli_println!("Open {url}")?;
            if let Some(code) = state["sign_in_code"].as_str() {
                aih::cli_println!("Code: {code}")?;
            }
            return Ok(());
        }
        if let Some(error) = state["sign_in_error"].as_str() {
            return Err(AppError::Client(error.into()));
        }
        if let Some(account) = state["account_id"].as_str() {
            aih::cli_println!("Signed in: {account}")?;
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    Err(AppError::Client(
        "login started; retry with --status to check progress".into(),
    ))
}

#[cfg(all(test, unix))]
#[tokio::test]
async fn default_login_only_falls_back_for_a_stopped_gateway() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("login.sock");
    let socket = path.to_str().unwrap();
    assert!(!try_default_login(socket).await.unwrap());

    let listener = tokio::net::UnixListener::bind(socket).unwrap();
    let replies = tokio::spawn(async move {
        for (request, body) in [
            ("GET /api/relay", r#"{"phase":"off"}"#),
            ("POST /api/relay/login", "{}"),
            (
                "GET /api/relay",
                r#"{"sign_in_error":"no browser","sign_in_url":"https://example.invalid/"}"#,
            ),
            ("GET /api/relay", "{}"),
        ] {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut headers = Vec::new();
            while !headers.ends_with(b"\r\n\r\n") {
                headers.push(stream.read_u8().await.unwrap());
            }
            assert!(headers.starts_with(format!("{request} HTTP/1.1\r\n").as_bytes()));
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).await.unwrap();
        }
    });
    assert!(try_default_login(socket).await.unwrap());
    assert!(try_default_login(socket).await.is_err());
    replies.await.unwrap();
}

fn run_status(socket: &str, remote: Option<&str>, json: bool) -> Result<()> {
    let status = match remote {
        Some(name) => aih::status::probe_remote(name),
        None => {
            let rt = tokio::runtime::Runtime::new().map_err(|e| AppError::Client(e.to_string()))?;
            rt.block_on(aih::status::probe(socket))
        }
    };
    if json {
        aih::cli_println!("{}", serde_json::to_string_pretty(&status).unwrap())?;
    } else {
        aih::cli_print!("{}", status.display())?;
    }
    if status.exit_code() != 0 {
        std::process::exit(status.exit_code());
    }
    Ok(())
}

fn run_serve(s: cli::ServeArgs) -> Result<()> {
    if let Some(link) = s.invite.clone() {
        let socket = s.socket.clone();
        let running = {
            let rt =
                tokio::runtime::Runtime::new().map_err(|e| AppError::HttpError(e.to_string()))?;
            rt.block_on(client::get_json::<Value>(
                &Target::Unix(socket.clone()),
                "/api/herd",
            ))
            .is_ok()
        };
        if running {
            return accept_invite(&socket, &link, s.invite_name.as_deref());
        }
        if !aih::invite::signed_in().map_err(AppError::Client)? {
            aih_auth::client::suppress_auto_login();
            let name = s.invite_name;
            std::thread::spawn(move || {
                if let Err(e) = accept_invite(&socket, &link, name.as_deref()) {
                    let _ = aih::cli_eprintln!("invite: {e}");
                }
            });
        }
    }
    for kind in [
        aih_platform::Root::Config,
        aih_platform::Root::Data,
        aih_platform::Root::State,
        aih_platform::Root::Cache,
    ] {
        aih_platform::root_checked(kind)?;
    }
    let ctl = aih::http_backend::Ctl::default();
    let tty_bin = if s.terminal {
        Some(aih::sidecar::sibling("aih-tty")?)
    } else {
        None
    };
    let (socket, name, ttys) = (s.socket.clone(), s.name.clone(), s.ttys.clone());
    aih::web::run_gateway(
        aih::web::GatewayOpts {
            port: s.port,
            socket: s.socket,
            proxy: s.proxy,
            tailscale: s.tailscale,
        },
        ctl,
        move || {
            if let Some(bin) = tty_bin {
                aih::web::set_supervisor(std::sync::Arc::new(aih::sidecar::Supervisor::spawn(
                    bin, &socket, &name, &ttys,
                )));
            } else {
                tracing::info!("terminal dashboard off; add --terminal to run aih-tty");
            }
        },
    )
}

/// `aih <anything aih does not know>` runs `aih-tty <the same>` from this
/// executable's directory, so `aih mcp`, `aih agent`, `aih tty -a` keep working.
#[cfg(unix)]
fn exec_sidecar(argv: Vec<std::ffi::OsString>) -> Result<()> {
    use std::os::unix::process::CommandExt;
    let bin = aih::sidecar::sibling("aih-tty")?;
    let err = std::process::Command::new(&bin).args(&argv).exec();
    Err(AppError::Client(format!("{}: {err}", bin.display())))
}

/// Explicit stdin passwords accept an empty line, but EOF supplies no password.
fn run_vnc_proxy(a: VncProxyArgs) -> Result<()> {
    use aih::error::AppError;
    // Preserve hostname listeners, but reject malformed endpoints before stdin.
    if !a
        .listen
        .rsplit_once(':')
        .is_some_and(|(host, port)| !host.is_empty() && port.parse::<u16>().is_ok())
    {
        return Err(AppError::Client(
            "listen must be a host:port endpoint".into(),
        ));
    }
    let pass = if a.password_stdin {
        read_password_stdin()?
    } else if let Some(p) = a.password {
        p
    } else if let Ok(p) = std::env::var("AIH_VNC_PASSWORD") {
        p
    } else {
        return Err(AppError::Client(
            "no password: pass --password-stdin, $AIH_VNC_PASSWORD, or --password".into(),
        ));
    };
    aih::vncproxy::run(&a.listen, &a.target, &a.user, &pass)
}

/// Reprint the proxy URL and its QR, for when the terminal that ran
/// `serve --proxy` is long gone. On a terminal, wait for the scanned device's
/// pairing request and approve it with the PIN shown on that device.
///
/// It asks the running server rather than reading `proxy.json`: the URL now
/// carries a pairing code minted and rotated by the process that holds the
/// device table.
/// The herd a pairing command talks to: this machine's socket, or a saved
/// herd through the relay.
enum Herd {
    Local(tokio::runtime::Runtime, Target),
    Remote(aih::relay_client::Dial),
}

impl Herd {
    fn local(target: Target) -> Result<Herd> {
        let rt = tokio::runtime::Runtime::new().map_err(|e| AppError::HttpError(e.to_string()))?;
        Ok(Herd::Local(rt, target))
    }

    fn remote(name: &str) -> Result<Herd> {
        let creds = aih::relay_client::resolve(Some(name), None, None, None)?;
        Ok(Herd::Remote(aih::relay_client::Dial::new(creds)))
    }

    fn json(path: &str, answer: (u16, Vec<u8>)) -> Result<Value> {
        match answer {
            (200, body) => serde_json::from_slice(&body)
                .map_err(|e| AppError::HttpError(format!("{path}: bad JSON: {e}"))),
            (status, _) => Err(AppError::HttpError(format!("{path}: HTTP {status}"))),
        }
    }

    fn get(&self, path: &str) -> Result<Value> {
        match self {
            Herd::Local(rt, target) => rt.block_on(client::get_json(target, path)),
            Herd::Remote(dial) => Self::json(path, dial.get(path)?),
        }
    }

    fn post(&self, path: &str, body: &Value) -> Result<Value> {
        match self {
            Herd::Local(rt, target) => rt.block_on(client::post_json_value(target, path, body)),
            Herd::Remote(dial) => {
                let headers = [("content-type", "application/json")];
                Self::json(
                    path,
                    dial.post(path, &headers, body.to_string().as_bytes())?,
                )
            }
        }
    }

    /// False when `timeout` passed before `on_event` returned false.
    fn events(
        &self,
        path: &str,
        timeout: Duration,
        on_event: &mut (dyn FnMut(&str, &str) -> bool + Send),
    ) -> Result<bool> {
        match self {
            Herd::Local(rt, target) => {
                let read = rt.block_on(async {
                    tokio::time::timeout(timeout, client::get_sse_stream(target, path, on_event))
                        .await
                });
                match read {
                    Ok(done) => done.map(|()| true),
                    Err(_) => Ok(false),
                }
            }
            Herd::Remote(dial) => dial.events(path, timeout, on_event),
        }
    }
}

fn run_join(args: JoinArgs) -> Result<()> {
    use std::io::IsTerminal;
    let herd = match &args.remote {
        Some(name) => Herd::remote(name)?,
        None => Herd::local(Target::parse(
            args.socket
                .as_deref()
                .unwrap_or(&aih::web::default_socket_path()),
        ))?,
    };
    if args.pair {
        require_pairing_terminal()?;
        if !pair_pending(&herd, false)? {
            aih::cli_eprintln!("No pending pairing requests.")?;
        }
        return Ok(());
    }
    let can_approve = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    if can_approve && pair_pending(&herd, true)? {
        return Ok(());
    }
    #[cfg(unix)]
    if args.socket.is_none() && args.remote.is_none() && aih::tunnel::load().is_none() {
        return Err(AppError::HttpError(
            "no proxy configured — run `aih serve --proxy wss://…` first".into(),
        ));
    }
    let relay = herd.get("/api/relay")?;
    require_join_relay(&relay)?;
    let link = herd.get("/api/access-link?kind=web")?;
    let Some(uri) = link.get("uri").and_then(Value::as_str) else {
        let why = link
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("no server on the socket");
        return Err(AppError::HttpError(why.to_string()));
    };
    aih::cli_println!("{uri}")?;
    if std::io::stdout().is_terminal() && std::env::var("TERM").is_ok_and(|term| term != "dumb") {
        aih::cli_println!("\n{}", aih::qr::terminal(uri)?)?;
    }
    aih::cli_eprintln!(
        "This pairing code is valid for up to {} minutes.",
        CODE_TTL_MS / 60_000
    )?;
    if !can_approve {
        return Ok(());
    }

    let code_id = aih::connection::pairing_code_id(uri)
        .ok_or_else(|| AppError::Client("join link has no pairing code".into()))?;
    aih::cli_eprintln!("Waiting for a device to scan this code…")?;
    let Some(requests) =
        wait_pair_requests(&herd, Duration::from_millis(CODE_TTL_MS), |requests| {
            join_pair_request(requests, &code_id).is_some()
        })?
    else {
        aih::cli_eprintln!("No pairing request arrived. Run `aih join` for a fresh code.")?;
        return Ok(());
    };
    let request = join_pair_request(&requests, &code_id).unwrap();
    approve_pair(&herd, &request).map(|_| ())
}

fn bash_quote(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn run_invite(args: InviteArgs) -> Result<()> {
    require_pairing_terminal()?;
    let rt = tokio::runtime::Runtime::new().map_err(|e| AppError::HttpError(e.to_string()))?;
    let target = Target::Unix(args.socket.unwrap_or_else(aih::web::default_socket_path));
    let relay: Value = rt.block_on(client::get_json(&target, "/api/relay"))?;
    require_join_relay(&relay)?;
    let invite: Value = rt.block_on(client::post_json_value(
        &target,
        "/api/invite",
        &serde_json::json!({ "name": args.name }),
    ))?;
    let (Some(link), Some(code_id)) = (invite["link"].as_str(), invite["code_id"].as_str()) else {
        return Err(AppError::Client(
            "this herd could not create an invite".into(),
        ));
    };
    let name_arg = args.name.as_deref().map_or_else(String::new, |name| {
        format!(" --invite-name {}", bash_quote(name))
    });
    aih::cli_println!(
        "On the new machine, run:\n\n  curl -fsSL https://aiherd.dev/install.sh | bash -s -- serve --invite {}{name_arg}\n",
        bash_quote(link)
    )?;
    aih::cli_eprintln!("The invite is good for 10 minutes. Waiting for the new herd…")?;
    let code_id = code_id.to_owned();
    let path = format!("/api/invite/result?code_id={code_id}");
    let prompt_target = target.clone();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let prompt = || -> Result<bool> {
            let herd = Herd::local(prompt_target)?;
            let Some(requests) = wait_pair_requests(&herd, Duration::from_secs(600), |requests| {
                join_pair_request(requests, &code_id).is_some()
            })?
            else {
                return Err(AppError::Client(
                    "No herd used the invite. Run `aih invite` for a fresh one.".into(),
                ));
            };
            approve_pair(&herd, &join_pair_request(&requests, &code_id).unwrap())
        };
        let _ = tx.send(prompt());
    });
    let mut deadline = std::time::Instant::now() + Duration::from_secs(720);
    while std::time::Instant::now() < deadline {
        let result: Value = rt.block_on(client::get_json(&target, &path))?;
        if result["done"].as_bool() == Some(true) {
            if let Some(error) = result["error"].as_str() {
                return Err(AppError::Client(format!(
                    "The herd joined, but its connection could not be saved: {error}"
                )));
            }
            match (result["saved"].as_bool(), result["name"].as_str()) {
                (Some(true), Some(name)) => {
                    let name = aih::util::terminal_label(name);
                    aih::cli_println!(
                        "Added {name} to your account — `aih ssh {}` works once it connects.",
                        bash_quote(&name)
                    )
                }
                _ => aih::cli_println!(
                    "Added the herd to your account. A saved connection to it already existed and was left as it is."
                ),
            }?;
            return Ok(());
        }
        match rx.try_recv() {
            Ok(Ok(false)) => return Ok(()),
            Ok(Ok(true)) => deadline = std::time::Instant::now() + Duration::from_secs(120),
            Ok(Err(error)) => return Err(error),
            Err(_) => {}
        }
        std::thread::sleep(Duration::from_secs(2));
    }
    Err(AppError::Client(
        "the new herd was approved but did not finish joining — check its output".into(),
    ))
}

fn accept_invite(socket: &str, link: &str, name: Option<&str>) -> Result<()> {
    let rt = tokio::runtime::Runtime::new().map_err(|e| AppError::HttpError(e.to_string()))?;
    let target = Target::Unix(socket.to_string());
    let mut up = false;
    for _ in 0..60 {
        if rt
            .block_on(client::get_json::<Value>(&target, "/api/herd"))
            .is_ok()
        {
            up = true;
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    if !up {
        return Err(AppError::Client("the herd did not start".into()));
    }
    let accepted: Value = rt.block_on(client::post_json_value(
        &target,
        "/api/invite/accept",
        &serde_json::json!({ "link": link, "name": name }),
    ))?;
    if accepted["already_signed_in"] == true {
        return Ok(());
    }
    let mut shown = false;
    for _ in 0..720 {
        let status: Value = rt.block_on(client::get_json(&target, "/api/invite/accept"))?;
        if let Some(reason) = status["error"].as_str() {
            return Err(AppError::Client(format!("the invite failed: {reason}")));
        }
        if status["done"].as_bool() == Some(true) {
            aih::cli_println!("This herd joined your account.")?;
            return Ok(());
        }
        if let (false, Some(pin)) = (shown, status["pin"].as_str()) {
            shown = true;
            aih::cli_println!(
                "Pairing code {pin} — type it at the `aih invite` prompt on the inviting machine."
            )?;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    Err(AppError::Client("the invite timed out".into()))
}

// A configured relay can still be waiting for admission.
fn require_join_relay(state: &Value) -> Result<()> {
    if state["connected_since"].as_u64().is_some() {
        return Ok(());
    }
    if state["sign_in_required"].as_bool() == Some(true) {
        return Err(AppError::Client(
            "this gateway is not signed in — run `aih login` (with the same --socket, if specified), complete browser sign-in, then run `aih join` again".into(),
        ));
    }
    let reason = state["error"]
        .as_str()
        .unwrap_or("waiting for a relay connection");
    Err(AppError::Client(format!(
        "cannot create a pairing QR while the gateway is disconnected: {reason}. Retry `aih join` once connected"
    )))
}

fn require_pairing_terminal() -> Result<()> {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
        return Err(AppError::Client(
            "pairing requires an interactive terminal on stdin and stderr".into(),
        ));
    }
    Ok(())
}

/// The server sends pending requests in its first SSE keyframe, including
/// requests made before this command started.
fn wait_pair_requests(
    herd: &Herd,
    timeout: Duration,
    accept: impl Fn(&[PairRequestJson]) -> bool + Send + Sync,
) -> Result<Option<Vec<PairRequestJson>>> {
    let mut matched = None;
    let answered = herd.events("/api/processes", timeout, &mut |event, data| {
        if let Some(requests) = pair_requests(event, data) {
            if accept(&requests) {
                matched = Some(requests);
                return false;
            }
        }
        true
    })?;
    match matched {
        None if answered => Err(AppError::Client(
            "pairing watch ended before a request arrived".into(),
        )),
        matched => Ok(matched),
    }
}

fn pair_pending(herd: &Herd, offer_new_qr: bool) -> Result<bool> {
    use std::io::Write;
    // Through the relay the first keyframe also waits for the dial.
    let patience = match herd {
        Herd::Local(..) => 5,
        Herd::Remote(_) => 20,
    };
    let pending = wait_pair_requests(herd, Duration::from_secs(patience), |_| true)?
        .ok_or_else(|| AppError::Client("timed out reading pending pairing requests".into()))?;
    if pending.is_empty() {
        return Ok(false);
    }
    aih::cli_eprintln!("Pending pairing requests:")?;
    for (index, request) in pending.iter().enumerate() {
        aih::cli_eprintln!(
            "  {}. {:?} ({:?}) via {:?}",
            index + 1,
            request.name,
            request.platform,
            request.via
        )?;
    }
    if offer_new_qr {
        aih::cli_eprintln!("  0. Show a new QR code")?;
    }
    loop {
        aih::cli_eprint!(
            "Select a request{}: ",
            if offer_new_qr {
                " (0 for a new QR)"
            } else {
                ""
            }
        )?;
        std::io::stderr().flush().map_err(AppError::Io)?;
        let mut answer = String::new();
        if std::io::stdin()
            .read_line(&mut answer)
            .map_err(AppError::Io)?
            == 0
        {
            return Ok(true);
        }
        let answer = answer.trim();
        if offer_new_qr && answer == "0" {
            return Ok(false);
        }
        if answer.is_empty() {
            return Ok(true);
        }
        if let Ok(index) = answer.parse::<usize>() {
            if let Some(request) = index.checked_sub(1).and_then(|i| pending.get(i)) {
                approve_pair(herd, request)?;
                return Ok(true);
            }
        }
        aih::cli_eprintln!("Choose a number from the list.")?;
    }
}

fn approve_pair(herd: &Herd, request: &PairRequestJson) -> Result<bool> {
    use std::io::Write;
    aih::cli_eprintln!(
        "{:?} ({:?}) wants to pair via {:?}. Enter the pairing code shown on that device.",
        request.name,
        request.platform,
        request.via
    )?;
    loop {
        aih::cli_eprint!("Pairing code (3 or 6 digits, blank to cancel): ")?;
        std::io::stderr().flush().map_err(AppError::Io)?;
        let mut pin = String::new();
        if std::io::stdin().read_line(&mut pin).map_err(AppError::Io)? == 0 {
            return Ok(false);
        }
        let pin = pin.trim();
        if pin.is_empty() {
            aih::cli_eprintln!("Pairing left pending.")?;
            return Ok(false);
        }
        if !matches!(pin.len(), 3 | 6) || !pin.bytes().all(|b| b.is_ascii_digit()) {
            aih::cli_eprintln!("Enter the 3 or 6 digits shown on the device.")?;
            continue;
        }
        let result = herd.post(
            "/api/pair/approve",
            &serde_json::json!({"pair_id": &request.pair_id, "pin": pin}),
        )?;
        if result["ok"] == true {
            aih::cli_eprintln!("Device paired.")?;
            return Ok(true);
        }
        let why = result["error"]
            .as_str()
            .unwrap_or("pairing was not approved");
        aih::cli_eprintln!("{why}")?;
        if why != "wrong code" {
            return Err(AppError::Client(why.into()));
        }
    }
}

fn pair_requests(event: &str, data: &str) -> Option<Vec<PairRequestJson>> {
    if event != "pair_requests" {
        return None;
    }
    serde_json::from_str(data).ok()
}

fn join_pair_request(requests: &[PairRequestJson], code_id: &str) -> Option<PairRequestJson> {
    requests
        .iter()
        .find(|request| request.code_id.as_deref() == Some(code_id))
        .cloned()
}

#[cfg(test)]
mod join_tests {
    use super::{join_pair_request, pair_requests, require_join_relay};
    use crate::cli::{Args, Command};
    use clap::Parser;

    #[test]
    fn join_requires_a_published_relay_before_minting_a_qr() {
        let unsigned = serde_json::json!({
            "phase": "serving", "connected_since": null, "sign_in_required": true
        });
        assert!(require_join_relay(&unsigned)
            .unwrap_err()
            .to_string()
            .contains("aih login"));
        let disconnected = serde_json::json!({
            "phase": "serving", "connected_since": null, "error": "network unreachable"
        });
        assert!(require_join_relay(&disconnected)
            .unwrap_err()
            .to_string()
            .contains("network unreachable"));
        let connected = serde_json::json!({"connected_since": 123, "sign_in_required": false});
        assert!(require_join_relay(&connected).is_ok());
    }

    #[test]
    fn join_only_offers_requests_from_its_printed_code() {
        let requests = r#"[
            {"pair_id":"other","name":"other phone","platform":"android","user_agent":"test","via":"relay","code_id":"old","requested_at":1},
            {"pair_id":"local","name":"local","platform":"ios","user_agent":"test","via":"socket","code_id":null,"requested_at":1},
            {"pair_id":"right","name":"my phone","platform":"android","user_agent":"test","via":"relay","code_id":"printed","requested_at":1}
        ]"#;
        assert!(pair_requests("tty_list", requests).is_none());
        let requests = pair_requests("pair_requests", requests).unwrap();
        assert!(join_pair_request(&requests, "missing").is_none());
        let request = join_pair_request(&requests, "printed").unwrap();
        assert_eq!(request.pair_id, "right");
    }

    #[test]
    fn invite_and_serve_invite_parse() {
        let invite = Args::try_parse_from(["aih", "invite"]).unwrap();
        assert!(matches!(invite.command, Some(Command::Invite(args)) if args.name.is_none()));
        let invite = Args::try_parse_from(["aih", "invite", "--name", " Runner's box "]).unwrap();
        assert!(
            matches!(invite.command, Some(Command::Invite(args)) if args.name.as_deref() == Some("Runner's box"))
        );
        let serve = Args::try_parse_from([
            "aih",
            "serve",
            "--invite",
            "aih+relay://r?s=00",
            "--invite-name",
            "Runner's box",
        ])
        .unwrap();
        assert!(matches!(serve.command, Some(Command::Serve(args))
                if args.invite.as_deref() == Some("aih+relay://r?s=00")
                    && args.invite_name.as_deref() == Some("Runner's box")));
        assert!(Args::try_parse_from(["aih", "serve", "--invite-name", "runner"]).is_err());
        assert!(Args::try_parse_from(["aih", "invite", "--name", "a\nb"]).is_err());
    }

    #[test]
    fn pair_commands_parse() {
        let join = Args::try_parse_from(["aih", "join", "--pair"]).unwrap();
        assert!(matches!(join.command, Some(Command::Join(args)) if args.pair));
        let pair = Args::try_parse_from(["aih", "pair"]).unwrap();
        assert!(matches!(pair.command, Some(Command::Pair { remote: None })));
        for argv in [
            &["aih", "pair", "-r", "mmic"][..],
            &["aih", "join", "--pair", "--remote", "mmic"],
            &["aih", "join", "-r", "mmic"],
        ] {
            let remote = match Args::try_parse_from(argv).unwrap().command.unwrap() {
                Command::Pair { remote } => remote,
                Command::Join(args) => args.remote,
                _ => panic!("{argv:?}"),
            };
            assert_eq!(remote.as_deref(), Some("mmic"), "{argv:?}");
        }
        assert!(Args::try_parse_from(["aih", "join", "-r", "mmic", "--socket", "x"]).is_err());
        match Args::try_parse_from(["aih", "status", "-r", "mmic", "--json"])
            .unwrap()
            .command
        {
            Some(Command::Status { remote, json, .. }) => {
                assert_eq!(remote.as_deref(), Some("mmic"));
                assert!(json);
            }
            _ => panic!("status -r"),
        }
        assert!(Args::try_parse_from(["aih", "status", "-r", "mmic", "--socket", "x"]).is_err());
    }
}

/// `aih traffic` — where the bytes went, per way out. Straight out of the
/// store, so it needs no server: the numbers a stopped herd carried last month
/// are still there to read.
fn run_traffic(args: TrafficArgs) -> Result<()> {
    let days = args.days.clamp(1, 3650);
    let h = aih::traffic::history(days, args.bucket.map(|b| b.clamp(1, 24 * 30)));
    let bucket = h.bucket_hours;

    if args.json {
        aih::cli_println!("{}", serde_json::to_string_pretty(&h).unwrap())?;
        return Ok(());
    }
    if h.series.is_empty() {
        aih::cli_println!("{}", "Nothing has carried anything yet.".dimmed())?;
        return Ok(());
    }

    let out_total: u64 = h.series.iter().map(|s| s.tx).sum();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        / 3600;
    aih::cli_println!(
        "{:<18} {:>9} {:>9} {:>6}  {:>7} {:>7}  {}",
        "via".dimmed(),
        "out".dimmed(),
        "in".dimmed(),
        "share".dimmed(),
        "first".dimmed(),
        "last".dimmed(),
        format!("{days}d, {bucket}h columns").dimmed()
    )?;
    for s in &h.series {
        let share = if out_total == 0 {
            0.0
        } else {
            100.0 * s.tx as f64 / out_total as f64
        };
        aih::cli_println!(
            "{:<18} {:>9} {:>9} {:>5.0}%  {:>7} {:>7}  {}",
            trim(&s.via, 18).cyan(),
            human_bytes(s.tx),
            human_bytes(s.rx),
            share,
            s.first_hour.map_or("—".into(), |x| age(now, x)),
            s.last_hour.map_or("—".into(), |x| age(now, x)),
            // A row can be empty in the window and still have carried
            // something once; say so rather than reading as "never".
            if s.buckets.is_empty() {
                format!(
                    "{}",
                    format!("({} out, before this window)", human_bytes(s.total_tx)).dimmed()
                )
            } else {
                sparkline(&h, &s.buckets, now)
            }
        )?;
    }
    let all_out: u64 = h.series.iter().map(|s| s.total_tx).sum();
    let all_in: u64 = h.series.iter().map(|s| s.total_rx).sum();
    aih::cli_println!(
        "{:<18} {:>9} {:>9}   {}",
        "all time".dimmed(),
        human_bytes(all_out),
        human_bytes(all_in),
        "out / in, every way out, everything the store holds".dimmed()
    )?;
    Ok(())
}

fn trim(s: &str, n: usize) -> String {
    // The relay is a ws url; its host is the part that identifies it.
    let s = s
        .strip_prefix("wss://")
        .or_else(|| s.strip_prefix("ws://"))
        .unwrap_or(s)
        .trim_end_matches('/');
    if s.chars().count() <= n {
        return s.to_string();
    }
    format!("{}…", s.chars().take(n - 1).collect::<String>())
}

fn human_bytes(n: u64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i > 0 && v < 10.0 {
        format!("{v:.1} {}", units[i])
    } else {
        format!("{} {}", v.round(), units[i])
    }
}

/// Hours ago, as something readable at a glance.
fn age(now: u64, hour: u64) -> String {
    match now.saturating_sub(hour) {
        0 => "now".into(),
        h if h < 48 => format!("{h}h"),
        h => format!("{}d", h / 24),
    }
}

/// One column per bucket over the whole window, height by square root of the
/// busiest — the same scaling the dashboards use, for the same reason. The
/// empty buckets have to be put back: the store sends only the ones that
/// carried something, and without the gaps the columns stop meaning a time.
fn sparkline(
    h: &aih::traffic::TrafficHistoryJson,
    buckets: &[aih::traffic::TrafficHourJson],
    now: u64,
) -> String {
    const BLOCKS: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];
    let b = h.bucket_hours.max(1);
    let first = h.from_hour / b;
    let cols = (now / b).saturating_sub(first) as usize + 1;
    let mut col = vec![0u64; cols];
    for x in buckets {
        let i = (x.hour / b).saturating_sub(first) as usize;
        if let Some(c) = col.get_mut(i) {
            *c += x.rx + x.tx;
        }
    }
    let peak = col.iter().copied().max().unwrap_or(0);
    if peak == 0 {
        return String::new();
    }
    col.iter()
        .map(|v| {
            if *v == 0 {
                return ' ';
            }
            let f = (*v as f64 / peak as f64).sqrt();
            BLOCKS[((f * (BLOCKS.len() - 1) as f64).round() as usize).min(BLOCKS.len() - 1)]
        })
        .collect()
}

#[cfg(windows)]
fn exec_sidecar(argv: Vec<std::ffi::OsString>) -> Result<()> {
    let bin = aih::sidecar::sibling("aih-tty")?;
    let status = std::process::Command::new(bin).args(argv).status()?;
    std::process::exit(status.code().unwrap_or(1));
}

#[cfg(unix)]
fn run_share(args: cli::ShareArgs) -> Result<()> {
    let rt = tokio::runtime::Runtime::new()?;
    if let Some(url) = args.get {
        if args.action.is_some() {
            return Err(AppError::Client(
                "--get cannot be combined with a share subcommand".into(),
            ));
        }
        let saved = rt.block_on(aih::share::download(url.as_deref(), args.output.as_deref()))?;
        aih::cli_eprintln!(
            "Downloaded {}",
            aih::util::terminal_label(&saved.to_string_lossy())
        )?;
        return Ok(());
    }
    let socket = args.socket.unwrap_or_else(aih::web::default_socket_path);
    let target = Target::Unix(socket);
    let (method, path, body) = match args.action {
        Some(cli::ShareAction::List) => ("GET", "/api/internal/shares".into(), Vec::new()),
        Some(cli::ShareAction::Url { id }) | Some(cli::ShareAction::Revoke { id })
            if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            return Err(AppError::Client("invalid share ID".into()))
        }
        Some(cli::ShareAction::Url { id }) => {
            ("GET", format!("/api/internal/shares/{id}"), Vec::new())
        }
        Some(cli::ShareAction::Revoke { id }) => {
            ("DELETE", format!("/api/internal/shares/{id}"), Vec::new())
        }
        None => {
            let path = args.path.ok_or_else(|| {
                AppError::Client(
                    "usage: aih share PATH [--expires 2h], aih share --get [URL], or aih share list|url|revoke".into(),
                )
            })?;
            let path = path
                .canonicalize()
                .map_err(|e| AppError::Client(e.to_string()))?;
            let split = args
                .expires
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(args.expires.len());
            let n = args.expires[..split]
                .parse::<u64>()
                .map_err(|_| AppError::Client("invalid expiry".into()))?;
            let factor = match &args.expires[split..] {
                "s" | "" => 1,
                "m" => 60,
                "h" => 3600,
                "d" => 86400,
                _ => return Err(AppError::Client("expiry must use s, m, h or d".into())),
            };
            let expires_in = n
                .checked_mul(factor)
                .filter(|n| *n > 0 && *n <= 7 * 86400)
                .ok_or_else(|| {
                    AppError::Client("expiry must be between 1 second and 7 days".into())
                })?;
            ("POST", "/api/internal/shares".into(), serde_json::to_vec(&serde_json::json!({"path":path,"expires_in":expires_in,"request_id":aih_ohttp::hex(&aih_ohttp::rand_bytes::<16>())})).unwrap())
        }
    };
    let (status, bytes) = rt.block_on(client::status_request(
        &target,
        method,
        &path,
        "application/json",
        body,
    ))?;
    if status >= 300 {
        return Err(AppError::Client(String::from_utf8_lossy(&bytes).into()));
    }
    if status == 204 {
        aih::cli_println!("Share revoked")?;
        return Ok(());
    }
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|e| AppError::Client(e.to_string()))?;
    if let Some(url) = value["url"].as_str() {
        if let Some(root) = value["share"]["root"].as_str() {
            aih::cli_eprintln!(
                "Sharing {root} read-only until Unix time {}. Stops on herd restart.",
                value["share"]["expires"]
            )?;
        }
        aih::cli_println!("{url}")?;
    } else {
        aih::cli_println!("{}", serde_json::to_string_pretty(&value).unwrap())?;
    }
    Ok(())
}

fn run_expose(args: cli::ExposeArgs) -> Result<()> {
    let rt = tokio::runtime::Runtime::new().map_err(|e| AppError::Client(e.to_string()))?;
    if let cli::ExposeAction::Connect { link, listen } = args.action {
        let result = rt.block_on(aih::expose::connect(&link, &listen));
        rt.shutdown_timeout(std::time::Duration::from_secs(1));
        return result;
    }
    let native = matches!(args.action, cli::ExposeAction::Create { native: true, .. });
    let (method, path, body) = match args.action {
        cli::ExposeAction::List => ("GET", "/api/internal/exposures".into(), Vec::new()),
        cli::ExposeAction::Revoke { id } => {
            if id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(AppError::Client("invalid exposure ID".into()));
            }
            (
                "DELETE",
                format!("/api/internal/exposures/{id}"),
                Vec::new(),
            )
        }
        cli::ExposeAction::Create {
            upstream, expires, ..
        } => {
            aih::expose::Upstream::parse(&upstream).map_err(AppError::Client)?;
            let split = expires
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(expires.len());
            let n = expires[..split]
                .parse::<u64>()
                .map_err(|_| AppError::Client("invalid expiry".into()))?;
            let factor = match &expires[split..] {
                "" | "s" => 1,
                "m" => 60,
                "h" => 3600,
                "d" => 86400,
                _ => return Err(AppError::Client("expiry must use s, m, h or d".into())),
            };
            let expires_in = n
                .checked_mul(factor)
                .filter(|n| *n > 0 && *n <= 7 * 86400)
                .ok_or_else(|| AppError::Client("expiry must be between 1s and 7d".into()))?;
            ("POST","/api/internal/exposures".into(),serde_json::to_vec(&serde_json::json!({"upstream":upstream,"expires_in":expires_in,"request_id":aih_ohttp::hex(&aih_ohttp::rand_bytes::<16>())})).unwrap())
        }
        cli::ExposeAction::Connect { .. } => unreachable!(),
    };
    let target = Target::Unix(args.socket.unwrap_or_else(aih::web::default_socket_path));
    let (status, bytes) = rt.block_on(client::status_request(
        &target,
        method,
        &path,
        "application/json",
        body,
    ))?;
    if status >= 300 {
        return Err(AppError::Client(String::from_utf8_lossy(&bytes).into()));
    }
    if status == 204 {
        aih::cli_println!("Exposure revoked")?;
        return Ok(());
    }
    let value: Value =
        serde_json::from_slice(&bytes).map_err(|e| AppError::Client(e.to_string()))?;
    if let Some(url) = value["url"].as_str() {
        if native {
            aih::cli_println!("{url}")?;
        } else {
            aih::cli_println!("{}", aih::expose::browser_url(url)?)?;
        }
    } else {
        aih::cli_println!("{}", serde_json::to_string_pretty(&value).unwrap())?;
    }
    Ok(())
}

fn run_talk(args: cli::TalkArgs) -> Result<()> {
    use aih::talk::worker::Control;
    use cli::TalkAction;
    let room_id = match &args.action {
        TalkAction::Start { .. }
        | TalkAction::Session {
            action: cli::TalkSessionAction::Write { .. },
        } => None,
        TalkAction::Session {
            action:
                cli::TalkSessionAction::Publish { id, .. } | cli::TalkSessionAction::Follow { id, .. },
        }
        | TalkAction::Next { id, .. }
        | TalkAction::Reply { id, .. }
        | TalkAction::Status { id }
        | TalkAction::Stop { id }
        | TalkAction::Say { id, .. }
        | TalkAction::Extend { id, .. } => Some(id),
    };
    if room_id.is_some_and(|id| id.len() != 32 || !id.bytes().all(|b| b.is_ascii_hexdigit())) {
        return Err(AppError::Client("invalid room ID".into()));
    }
    if let TalkAction::Session {
        action: cli::TalkSessionAction::Write { file },
    } = &args.action
    {
        let file = if file.is_absolute() {
            file.clone()
        } else {
            std::env::current_dir()
                .map_err(|e| AppError::Client(e.to_string()))?
                .join(file)
        };
        let parent = file
            .parent()
            .ok_or_else(|| AppError::Client("missing export directory".into()))?;
        if parent.exists() {
            aih_platform::validate_private_dir(parent).map_err(|_| {
                AppError::Client("use a dedicated private export directory (0700 on Unix)".into())
            })?;
        }
        if file.file_name().is_none() || file.symlink_metadata().is_ok_and(|m| !m.is_file()) {
            return Err(AppError::Client(
                "export destination must be a regular file".into(),
            ));
        }
        // Check the nearest existing ancestor without creating directories or files.
        if let Some(ancestor) = parent.ancestors().find(|p| p.exists()) {
            if !ancestor.is_dir() {
                return Err(AppError::Client("export parent must be a directory".into()));
            }
        }
        use std::io::{IsTerminal, Read};
        let stdin = std::io::stdin();
        if stdin.is_terminal() {
            return Err(AppError::Client(
                "session write requires complete JSON on stdin".into(),
            ));
        }
        let mut bytes = Vec::new();
        stdin
            .lock()
            .take((aih::talk::history::MAX_EXPORT + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|e| AppError::Client(e.to_string()))?;
        let export = aih::talk::history::Export::parse(&bytes)
            .map_err(|(_, e)| AppError::Client(e.into()))?;
        aih_platform::atomic_write(&file, &bytes).map_err(|e| AppError::Client(e.to_string()))?;
        aih::cli_println!(
            "{}",
            serde_json::json!({"written":true,"revision":export.revision,"messages":export.messages.len()})
        )?;
        return Ok(());
    }
    fn duration(raw: &str) -> Result<u64> {
        let split = raw.find(|c: char| !c.is_ascii_digit()).unwrap_or(raw.len());
        let n = raw[..split]
            .parse::<u64>()
            .map_err(|_| AppError::Client("invalid duration".into()))?;
        let factor = match &raw[split..] {
            "" | "s" => 1000,
            "ms" => 1,
            "m" => 60_000,
            "h" => 3_600_000,
            "d" => 86_400_000,
            _ => {
                return Err(AppError::Client(
                    "duration must use ms, s, m, h or d".into(),
                ))
            }
        };
        n.checked_mul(factor)
            .filter(|n| *n > 0 && *n <= 7 * 86_400_000)
            .ok_or_else(|| AppError::Client("duration must be positive and at most 7d".into()))
    }
    // Validate before attaching to a controller or reading gateway state.
    let deadline_ms = match &args.action {
        TalkAction::Next {
            deadline: Some(d), ..
        } => Some(duration(d)?),
        _ => None,
    };
    let extend_seconds = match &args.action {
        TalkAction::Extend { by, .. } => {
            let ms = duration(by)?;
            if ms < 1000 || ms % 1000 != 0 {
                return Err(AppError::Client(
                    "extension must be a whole number of seconds".into(),
                ));
            }
            ms / 1000
        }
        _ => 0,
    };
    let reply_bytes = if match &args.action {
        TalkAction::Reply { .. } => true,
        TalkAction::Say { text, .. } => text == "-",
        _ => false,
    } {
        use std::io::IsTerminal;
        let stdin = std::io::stdin();
        Some(
            aih::talk::read_reply_input(stdin.lock(), stdin.is_terminal())
                .map_err(|e| AppError::Client(e.to_string()))?,
        )
    } else {
        None
    };
    let rt = tokio::runtime::Runtime::new().map_err(|e| AppError::Client(e.to_string()))?;
    let target = Target::Unix(args.socket.unwrap_or_else(aih::web::default_socket_path));
    rt.block_on(async {
        let (method,path,body) = match &args.action {
            TalkAction::Start {title,description,expires,sandbox,mode,history} => {
                let ms = duration(expires)?;
                if ms < 1000 || ms % 1000 != 0 { return Err(AppError::Client("expiry must be a whole number of seconds".into())); }
                ("POST", "/api/internal/talk".into(), serde_json::to_vec(&serde_json::json!({"title":title,"description":description,"expires_in":ms/1000,"sandbox":sandbox,"watch":mode=="watch","history":history=="all"})).unwrap())
            },
            TalkAction::Session {action} => {
                let id = match action {
                    cli::TalkSessionAction::Publish {id,..} | cli::TalkSessionAction::Follow {id,..} => id,
                    cli::TalkSessionAction::Write {..} => unreachable!(),
                };
                ("GET", format!("/api/internal/talk/{id}"), Vec::new())
            },
            TalkAction::Next {id,..} | TalkAction::Reply {id,..} | TalkAction::Status {id} | TalkAction::Stop {id} | TalkAction::Say {id,..} | TalkAction::Extend {id,..} => {
                (if matches!(args.action,TalkAction::Stop {..}) {"DELETE"} else {"GET"}, format!("/api/internal/talk/{id}"),Vec::new())
            },
        };
        let (status,bytes) = client::status_request(&target,method,&path,"application/json",body).await?;
        if status >= 300 { return Err(AppError::Client(String::from_utf8_lossy(&bytes).into())); }
        if status == 204 { aih::cli_println!("{{\"state\":\"closed\"}}")?; return Ok(()); }
        let value: Value = serde_json::from_slice(&bytes).map_err(|e| AppError::Client(e.to_string()))?;
        let command = match args.action {
            TalkAction::Session { action } => {
                let path = value["control_socket"].as_str().ok_or_else(|| AppError::Client("missing private control socket".into()))?;
                let (file, follow) = match action {
                    cli::TalkSessionAction::Publish {file,..} => (file,false),
                    cli::TalkSessionAction::Follow {file,..} => (file,true),
                    cli::TalkSessionAction::Write {..} => unreachable!(),
                };
                aih::talk::history::publish_file(path,&file,follow).await.map_err(AppError::Io)?;
                return Ok(());
            },
            TalkAction::Next {..} => Some(Control::Next {deadline_ms}),
            TalkAction::Say {text,..} => Some(Control::Say {text: match reply_bytes {
                Some(bytes) => String::from_utf8(bytes).map_err(|_| AppError::Client("message must be UTF-8".into()))?,
                None => text,
            }}),
            TalkAction::Extend {..} => Some(Control::Extend {seconds: extend_seconds}),
            TalkAction::Reply {next,..} => {
                let path = value["control_socket"].as_str().ok_or_else(|| AppError::Client("missing private control socket".into()))?;
                let answer = aih::talk::reply_and_next(
                    path, reply_bytes.as_deref().unwrap(), next,
                    &mut aih::cli_output::OutputWriter(std::io::stdout()),
                    &mut aih::cli_output::DiagnosticWriter(std::io::stderr()),
                ).await.map_err(AppError::Io)?;
                if answer.value["error"] == "deadline_exceeded" { std::process::exit(124); }
                if answer.status >= 300 { return Err(AppError::Client("talk control command failed".into())); }
                return Ok(());
            },
            TalkAction::Start {..} => {
                if value["room"]["sandbox"] == "unavailable" { aih::cli_eprintln!("Warning: broker OS isolation unavailable: {}",value["room"]["sandbox_reason"])?; }
                None
            },
            _ => None,
        };
        if let Some(command) = command {
            let path = value["control_socket"].as_str().ok_or_else(|| AppError::Client("missing private control socket".into()))?;
            let answer = aih::talk::local_control(path,command).await.map_err(|e| AppError::Client(e.to_string()))?;
            aih::cli_println!("{}",serde_json::to_string(&answer.value).unwrap())?;
            if answer.value["error"] == "deadline_exceeded" { std::process::exit(124); }
            if answer.status >= 300 { return Err(AppError::Client("talk control command failed".into())); }
        } else { aih::cli_println!("{}",serde_json::to_string_pretty(&value).unwrap())?; }
        Ok(())
    })
}
