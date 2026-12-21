use crate::client_args::{ConnectionCmd, PaneArgs, RdpArgs, SshArgs, VncArgs};
use aih::error::{AppError, Result};

pub fn run_connection(command: ConnectionCmd, executable: &str) -> Result<()> {
    match command {
        ConnectionCmd::List { json } => aih::connection::list(json),
        ConnectionCmd::Add { link, name } => {
            aih::connection::add_for_command(link.as_deref(), name.as_deref(), executable)
        }
        ConnectionCmd::Rename { old, new } => aih::connection::rename(&old, &new),
        ConnectionCmd::Rm { name } => aih::connection::rm(&name),
    }
}

pub fn read_password_stdin() -> Result<String> {
    let mut password = String::new();
    if std::io::stdin().read_line(&mut password)? == 0 {
        return Err(AppError::Client("no password on stdin (EOF)".into()));
    }
    Ok(password.trim_end_matches(['\n', '\r']).to_owned())
}

pub fn run_vnc(v: VncArgs) -> Result<()> {
    use aih::error::AppError;
    if v.verbose {
        std::env::set_var("AIH_VNC_VERBOSE", "1");
    }
    let creds = aih::relay_client::resolve(
        v.herd.as_deref(),
        v.url.as_deref(),
        v.secret.as_deref(),
        v.id.as_deref(),
    )?;
    if v.disable {
        return aih::ssh_client::run_vnc_disable(creds);
    }
    if v.enable && v.user.is_none() {
        return aih::ssh_client::run_vnc_enable_auto(creds, v.vnc_target.as_deref());
    }
    if v.enable {
        let user = v
            .user
            .ok_or_else(|| AppError::Client("--enable needs -u/--user <macOS account>".into()))?;
        let pass = if v.password_stdin {
            read_password_stdin()?
        } else if let Some(p) = v.password {
            p
        } else if let Ok(p) = std::env::var("AIH_VNC_PASSWORD") {
            p
        } else {
            return Err(AppError::Client(
                "no password: pass --password-stdin, $AIH_VNC_PASSWORD, or --password".into(),
            ));
        };
        return aih::ssh_client::run_vnc_enable(creds, &user, &pass, v.vnc_target.as_deref());
    }
    aih::ssh_client::run_vnc(creds, v.port, v.no_open)
}

/// A command named no herd: on a terminal, pick one of the saved relay herds
/// (`local` for this machine when `local` is set). None leaves the choice to
/// `resolve`, which takes a lone saved herd by itself. Exits when the user
/// quits the picker.
fn pick_herd(local: bool) -> Result<Option<String>> {
    let mut rows = aih::relay_client::herd_rows()?;
    if local {
        // ponytail: a herd saved under the name "local" loses to this row.
        rows.push(aih::pane_cli::Row {
            tty: "local".into(),
            manager: "this machine".into(),
            what: String::new(),
        });
    }
    match rows.len() {
        0 => Ok(None),
        1 => Ok(Some(rows.remove(0).tty)),
        _ if !aih::pane_cli::interactive() => Ok(None),
        _ => match aih::pane_cli::pick(&rows)? {
            Some(h) => Ok(Some(h)),
            None => std::process::exit(0),
        },
    }
}

pub fn run_rdp(mut r: RdpArgs) -> Result<()> {
    use aih::error::AppError;
    if r.herd.is_none() && r.secret.is_none() {
        r.herd = pick_herd(false)?;
    }
    let creds = aih::relay_client::resolve(
        r.herd.as_deref(),
        r.url.as_deref(),
        r.secret.as_deref(),
        r.id.as_deref(),
    )?;
    if r.list_desktops {
        return aih::ssh_client::run_rdp_list_desktops(creds);
    }
    if r.disable {
        return aih::ssh_client::run_rdp_disable(creds);
    }
    if r.enable {
        let user = r
            .user
            .ok_or_else(|| AppError::Client("--enable needs -u/--user <account>".into()))?;
        let pass = if r.password_stdin {
            read_password_stdin()?
        } else if let Some(p) = r.password {
            p
        } else if let Ok(p) = std::env::var("AIH_RDP_PASSWORD") {
            p
        } else {
            return Err(AppError::Client(
                "no password: pass --password-stdin, $AIH_RDP_PASSWORD, or --password".into(),
            ));
        };
        return aih::ssh_client::run_rdp_enable(
            creds,
            &user,
            &pass,
            r.rdp_target.as_deref(),
            r.rdp_security.as_deref(),
            r.desktop.as_deref(),
            r.session_mode.as_deref(),
        );
    }
    aih::ssh_client::run_rdp(creds, r.port, r.no_open)
}

pub fn run_pane(dial: aih::relay_client::Dial, a: &PaneArgs) -> Result<()> {
    aih::pane_cli::run(
        std::sync::Arc::new(dial),
        a.tty.as_deref(),
        a.history,
        a.json,
    )
}

pub fn run_ssh(
    mut args: SshArgs,
    mut local: Option<String>,
    mut listen: Option<String>,
    include_local: bool,
) -> Result<()> {
    use aih::relay_client::resolve;
    use aih::ssh_client::{run_connect, run_wrapper};
    // `aih ssh --url … -- -o X hostname` names no herd, and clap hands the first
    // ssh option over as one.
    if args.herd.as_deref().is_some_and(|h| h.starts_with('-')) {
        args.args.insert(0, args.herd.take().unwrap());
    }
    // `--local` names no herd — this machine's is the only one it can mean — so
    // the first positional is part of the ssh command line. Without this,
    // `aih ssh --local -- hostname` reads "hostname" as the herd and opens an
    // interactive shell instead of running it.
    if local.is_some() {
        if let Some(h) = args.herd.take() {
            args.args.insert(0, h);
        }
    }
    // `--listen` takes an optional address, so `aih ssh --listen mmic` hands the herd over
    // as one. An address has a port; a herd name does not.
    if let Some(v) = listen.as_deref() {
        let addr_like = v.contains(':') || v.chars().all(|c| c.is_ascii_digit());
        if !addr_like && args.herd.is_none() {
            args.herd = listen.take();
            listen = Some("127.0.0.1:0".into());
        } else if !v.contains(':') && addr_like {
            listen = Some(format!("127.0.0.1:{v}"));
        }
    }
    if args.herd.is_none()
        && local.is_none()
        && args.secret.is_none()
        && !args.connect
        && listen.is_none()
    {
        match pick_herd(include_local)? {
            Some(h) if include_local && h == "local" => local = Some(String::new()),
            h => args.herd = h,
        }
    }
    // Resolved here rather than passed through empty: the ProxyCommand below
    // carries the flag verbatim, and clap's optional value would swallow the
    // next token.
    if let Some(u) = &local {
        if u.is_empty() {
            local = Some(aih::local_transport::default_socket_path());
        }
    }
    let creds_flags = [
        ("--local", local.as_deref()),
        ("--url", args.url.as_deref()),
        ("--secret", args.secret.as_deref()),
        ("--id", args.id.as_deref()),
    ];
    // One dial for every arm: `--local` goes straight at this machine's herd,
    // everything else resolves a relay row.
    let dial = |args: &SshArgs| -> Result<std::sync::Arc<aih::relay_client::Dial>> {
        match local.as_deref() {
            Some(u) => aih::relay_client::Dial::local(u).map(std::sync::Arc::new),
            None => resolve(
                args.herd.as_deref(),
                args.url.as_deref(),
                args.secret.as_deref(),
                args.id.as_deref(),
            )
            .map(|c| std::sync::Arc::new(aih::relay_client::Dial::new(c))),
        }
    };
    if !args.connect && listen.is_none() {
        if args.list {
            return aih::ssh_client::list_panes(&*dial(&args)?);
        }
        if args.attach.as_deref() == Some("") {
            args.attach = Some(aih::ssh_client::newest_pane(&*dial(&args)?)?);
        }
        let (opts, cmd) = aih::ssh_client::split_ssh_args(&args.args);
        if args.attach.is_none()
            && !args.new
            && cmd.is_empty()
            && aih::ssh_client::ssh_interactive_session(&opts)
        {
            args.attach = aih::ssh_client::pick_pane(&*dial(&args)?)?;
        }
        return run_wrapper(
            args.herd.as_deref(),
            &creds_flags,
            &args.args,
            args.attach.as_deref(),
            || dial(&args),
        );
    }
    let d = dial(&args)?;
    match listen {
        #[cfg(feature = "gateway")]
        Some(addr) => aih::ssh_client::run_listen(&addr, d),
        #[cfg(not(feature = "gateway"))]
        Some(_) => unreachable!("the client CLI has no SSH listener argument"),
        None => run_connect(d),
    }
}
