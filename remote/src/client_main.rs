mod client_args;
mod client_commands;
mod client_log;

use aih::error::{AppError, Result};
use clap::{Parser, Subcommand};
use client_args::{ConnectionCmd, RdpArgs, RemoteCmd, SshArgs, ToolArgs, VncArgs, VncTunnelArgs};
use client_commands::{run_connection, run_pane, run_rdp, run_ssh, run_vnc};

#[derive(Parser)]
#[command(name = "aihc", version = env!("GIT_VERSION"), about = "Connect to an existing AIHerd")]
struct Args {
    /// Initial swarm genesis file or hash-pinned magnet
    #[arg(long, global = true)]
    swarm: Option<std::path::PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Pair, list, rename or forget saved herds
    #[command(alias = "conn", subcommand)]
    Connection(ConnectionCmd),
    /// Grant a verified AIHerd app access to saved connections
    #[cfg(target_os = "macos")]
    AllowApp {
        #[arg(default_value = "/Applications/AIHerd.app")]
        app: std::path::PathBuf,
    },
    /// Show the status of a saved herd
    Status {
        name: String,
        #[arg(long)]
        json: bool,
    },
    /// Act on a saved herd
    Remote {
        name: String,
        #[command(subcommand)]
        command: RemoteCmd,
    },
    /// Open or resume a shell on a paired herd, or run an SSH command
    Ssh(SshArgs),
    /// Copy files using saved herd names
    Scp(ToolArgs),
    /// Sync files using saved herd names
    Rsync(ToolArgs),
    /// Run Git using saved herd names
    Git(ToolArgs),
    /// Open or configure a paired herd's VNC desktop
    Vnc(VncArgs),
    /// Open VNC through an SSH port forward
    VncTunnel(VncTunnelArgs),
    /// Open or configure a paired herd's RDP desktop
    Rdp(RdpArgs),
}

fn main() {
    #[cfg(target_os = "linux")]
    unsafe {
        libc::umask(0o077);
    }
    #[cfg(target_os = "macos")]
    aih::credentials::enable_standalone_cli();
    let result = if std::env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("__git-ssh"))
    {
        aih::ssh_client::run_git_ssh(&std::env::args().skip(2).collect::<Vec<_>>())
    } else {
        run(Args::parse())
    };
    if let Err(error) = result {
        let code = aih::cli_output::exit_code(&error);
        if code != 0 {
            aih::cli_output::report_error(&error);
        }
        std::process::exit(code);
    }
}

fn run(args: Args) -> Result<()> {
    if let Some(path) = args.swarm {
        std::env::set_var("AIHERD_SWARM", path);
    }
    aih_swarm::selected()
        .map_err(|error| AppError::Client(format!("invalid initial swarm: {error}")))?;
    let mode = match &args.command {
        Command::Ssh(args) if args.connect => "connect",
        Command::Ssh(_) => "wrapper",
        Command::Connection(_) => "connection",
        #[cfg(target_os = "macos")]
        Command::AllowApp { .. } => "connection",
        Command::Remote { .. } => "pane",
        Command::Status { .. } => "status",
        Command::Scp(_) => "scp",
        Command::Rsync(_) => "rsync",
        Command::Git(_) => "git",
        Command::Vnc(_) | Command::VncTunnel(_) => "vnc",
        Command::Rdp(_) => "rdp",
    };
    client_log::init(mode);
    match args.command {
        Command::Connection(command) => run_connection(command, "aihc"),
        #[cfg(target_os = "macos")]
        Command::AllowApp { app } => {
            let count = aih::credentials::grant_app(&app)?;
            aih::cli_println!("Granted AIHerd access to {count} Keychain items.")?;
            Ok(())
        }
        Command::Status { name, json } => {
            let status = aih::status::probe_remote(&name);
            if json {
                aih::cli_println!("{}", serde_json::to_string_pretty(&status).unwrap())?;
            } else {
                aih::cli_print!("{}", status.display())?;
            }
            std::process::exit(status.exit_code());
        }
        Command::Remote {
            name,
            command: RemoteCmd::Pane(args),
        } => {
            let creds = aih::relay_client::resolve(Some(&name), None, None, None)?;
            run_pane(aih::relay_client::Dial::new(creds), &args)
        }
        Command::Ssh(args) => run_ssh(args, None, None, false),
        Command::Scp(args) => aih::ssh_client::run_tool("scp", &args.args),
        Command::Rsync(args) => aih::ssh_client::run_tool("rsync", &args.args),
        Command::Git(args) => aih::ssh_client::run_tool("git", &args.args),
        Command::Vnc(args) => run_vnc(args),
        Command::VncTunnel(args) => {
            aih::ssh_client::run_vnc_tunnel(args.herd.as_deref(), args.port, args.no_open)
        }
        Command::Rdp(args) => run_rdp(args),
    }
}
