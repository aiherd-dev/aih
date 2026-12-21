use clap::{Parser, Subcommand};
use std::ffi::OsString;

pub use crate::client_args::*;

#[derive(Parser, Debug)]
#[command(name = "aih")]
#[command(author, version = env!("GIT_VERSION"), about = "Manage AIHerd remote access, terminals and sharing", long_about = None)]
#[command(args_conflicts_with_subcommands = true)]
#[command(
    after_help = "With no arguments, shows status. Use aih serve to start the gateway.
Run aih <command> --help for options.

Terminal commands (require the aih-tty executable beside aih):
  agent (a), tty, search, ask, summaries, questions, mcp
  watch, watch-pty, find-terminals, monitor-pty, dump-tty
  score, search-rank, reflow, vsearch, stitch, mock
Run aih <terminal-command> --help for their options."
)]
pub struct Args {
    /// Initial swarm genesis file or hash-pinned magnet; isolates relay discovery
    #[arg(long, global = true)]
    pub swarm: Option<std::path::PathBuf>,
    #[command(subcommand)]
    pub command: Option<Command>,
    #[command(flatten)]
    pub serve: ServeArgs,
}

pub fn parse_cli(argv: impl ExactSizeIterator<Item = OsString>) -> Args {
    // Only a bare invocation is shorthand for status. Keep top-level serve
    // flags working even when the caller omits the serve subcommand.
    let default_command = (argv.len() == 1).then(|| OsString::from("status"));
    Args::parse_from(argv.chain(default_command))
}

#[derive(Subcommand, Debug)]
pub enum Command {
    /// Configure the relay origin for the selected private organization profile
    OrgRelay {
        #[command(subcommand)]
        command: OrgRelayCmd,
    },
    /// Show whether the local herd is running and connected to its relay
    Status {
        /// Running herd's Unix socket or Windows named pipe
        #[arg(long, default_value_t = aih::web::default_socket_path())]
        socket: String,
        /// A saved herd through the relay, by its `aih conn list` name
        #[arg(long, short = 'r', value_name = "NAME", conflicts_with = "socket")]
        remote: Option<String>,
        /// Print structured status, including confirmed stopped and probe-error states
        #[arg(long)]
        json: bool,
    },
    /// Expose a fixed local HTTP service through a revocable capability
    Expose(ExposeArgs),
    /// Invite trusted guests to ask this agent session questions
    Talk(TalkArgs),
    /// Print a temporary read-only URL for a file or directory, or download a shared file
    #[cfg(unix)]
    Share(ShareArgs),
    /// Install and manage the Windows remote gateway service
    #[cfg(windows)]
    Service(aih::windows_service::ServiceArgs),
    /// Sign this herd in through your browser, or show its current account
    Login {
        /// Override the running gateway's default Unix socket or Windows pipe.
        #[arg(long, conflicts_with_all = ["again", "link"])]
        socket: Option<String>,
        /// Only show the current sign-in
        #[arg(long)]
        status: bool,
        /// Reauthenticate the same account while keeping the herd on the relay.
        #[arg(long, conflicts_with = "status")]
        again: bool,
        /// Open the account page to link another GitHub, Google or Apple sign-in
        #[arg(long, conflicts_with_all = ["status", "again"])]
        link: bool,
    },

    /// Revoke this herd's relay login
    Logout,

    /// Start the gateway; add --terminal to run the pane dashboard
    Serve(ServeArgs),
    /// Print a pairing QR or approve a pending device on the running gateway
    Join(JoinArgs),

    /// Approve a pending device without generating a QR (alias for join --pair)
    Pair {
        /// A saved herd through the relay, by its `aih conn list` name
        #[arg(long, short = 'r', value_name = "NAME")]
        remote: Option<String>,
    },

    /// Print a command that adds a new herd to this account from another machine
    Invite(InviteArgs),

    /// Pair, list, rename or forget saved herds (alias: conn)
    #[command(alias = "conn", subcommand)]
    Connection(ConnectionCmd),

    /// Open or resume a shell on a paired herd, or run an SSH command
    Ssh(GatewaySshArgs),

    /// Copy files with scp using saved herd names (e.g. notes.md herd:~/)
    Scp(ToolArgs),

    /// Sync files with rsync using saved herd names (e.g. -av ./site/ herd:/site/)
    Rsync(ToolArgs),

    /// Run Git with saved herd names as SSH hosts (e.g. clone herd:projects/repo)
    Git(ToolArgs),

    /// Open or configure a paired herd's VNC desktop through the relay
    Vnc(VncArgs),

    /// Run a local VNC proxy that logs viewers into macOS Screen Sharing
    #[command(name = "vnc-proxy")]
    VncProxy(VncProxyArgs),

    /// Open VNC through an SSH port forward; the viewer handles desktop login
    #[command(name = "vnc-tunnel")]
    VncTunnel(VncTunnelArgs),

    /// Open or configure a paired herd's RDP desktop through the relay
    Rdp(RdpArgs),

    /// Summarize stored traffic by transport; recent activity may not yet be saved
    Traffic(TrafficArgs),

    /// Install and enable a systemd user service for this executable (Linux only)
    #[cfg(target_os = "linux")]
    InstallSystemd {
        /// Start the service now as well as enabling it for future logins
        #[arg(long)]
        now: bool,
        /// Replace an existing unit not generated by this command
        #[arg(long)]
        force: bool,
    },

    /// Run this herd as a login service, and restart it after an upgrade (macOS only)
    #[cfg(target_os = "macos")]
    InstallLaunchd {
        /// Replace an existing agent not generated by this command
        #[arg(long)]
        force: bool,
        #[arg(long, hide = true)]
        label: Option<String>,
        #[arg(long, hide = true)]
        socket: Option<String>,
        #[arg(long, hide = true)]
        no_terminal: bool,
    },

    /// Stop the login service and remove it; owned terminals are kept (macOS only)
    #[cfg(target_os = "macos")]
    UninstallLaunchd {
        #[arg(long, hide = true)]
        label: Option<String>,
    },

    /// Print diagnostic instructions for an agent preparing an AIHerd bug report
    Bug {
        /// Include this description of the problem above the diagnostic instructions
        #[arg(long)]
        note: Option<String>,
    },

    /// Show a pane of this machine's herd. No tty: list the panes
    ///
    /// Interactive: Ctrl-V or Ctrl-] v pastes a clipboard image without Enter.
    /// Ctrl-] d detaches; Ctrl-] s switches panes. With no image, Ctrl-V keeps
    /// its normal terminal behavior. Terminal Command-V may emit no image input.
    Pane {
        #[command(flatten)]
        args: PaneArgs,
        /// The herd's socket path or `http://host:port`
        #[arg(long, default_value_t = aih::web::default_socket_path())]
        local: String,
        /// A saved herd through the relay, by its `aih conn list` name
        #[arg(long, short = 'r', value_name = "NAME", conflicts_with = "local")]
        remote: Option<String>,
    },

    /// Act on a saved herd through the relay, by its `aih conn list` name
    Remote {
        /// Saved herd name from aih connection list
        name: String,
        #[command(subcommand)]
        command: RemoteCmd,
    },

    /// Anything else is handed to `aih-tty` beside this executable
    #[command(external_subcommand)]
    External(Vec<OsString>),
}

#[derive(Parser, Debug, Default)]
pub struct ServeArgs {
    /// Also listen on this TCP port with device pairing required. The private
    /// local socket remains available for approval. By default no TCP port is taken.
    #[arg(short, long)]
    pub port: Option<u16>,

    /// Local Unix socket or Windows named pipe to listen on
    #[arg(long, default_value_t = aih::web::default_socket_path())]
    pub socket: String,

    /// Relay WebSocket URL (e.g. wss://relay.example); requires relay login
    #[arg(long)]
    pub proxy: Option<String>,

    /// Join an account through an invite link from `aih invite`, without signing in here
    #[arg(long)]
    pub invite: Option<String>,

    /// Name to give this herd when it joins through an invite
    #[arg(long, requires = "invite", value_name = "NAME", value_parser = aih::invite::parse_name)]
    pub invite_name: Option<String>,

    /// Also serve on this machine's tailnet address, at this port. Device
    /// pairing is required, as on --port.
    #[arg(long)]
    pub tailscale: Option<u16>,

    /// Also run the pane dashboard: spawn `aih-tty serve` beside this binary
    #[arg(long)]
    pub terminal: bool,

    /// Process name filter for --terminal (case-insensitive substring)
    #[arg(long, default_value = "")]
    pub name: String,

    /// TTY filter for --terminal; repeat or separate names with commas
    #[arg(long = "tty", value_delimiter = ',')]
    pub ttys: Vec<String>,
}

#[derive(Parser, Debug)]
pub struct InviteArgs {
    /// Name for the new herd and its saved connection
    #[arg(long, value_name = "NAME", value_parser = aih::invite::parse_name)]
    pub name: Option<String>,

    /// Running herd's Unix socket or Windows named pipe.
    #[arg(long)]
    pub socket: Option<String>,
}

/// Arguments for the traffic subcommand
#[derive(Parser, Debug)]
pub struct TrafficArgs {
    /// Days back to summarize
    #[arg(long, default_value_t = 7)]
    pub days: u64,

    /// Hours per column (default: divide the range into about 56 columns)
    #[arg(long)]
    pub bucket: Option<u64>,

    /// Print the JSON the dashboard reads instead of a table
    #[arg(long)]
    pub json: bool,
}

/// Arguments for the ssh subcommand
#[derive(Parser, Debug)]
pub struct GatewaySshArgs {
    /// Accept SSH on this TCP address (default 127.0.0.1:0, port printed).
    /// Anyone reaching the listener can access the herd without another login.
    #[arg(long, num_args = 0..=1, default_missing_value = "127.0.0.1:0")]
    pub listen: Option<String>,

    /// Connect locally using a socket path or http://host:port; no value uses the default socket
    #[arg(long, num_args = 0..=1, default_missing_value = "")]
    pub local: Option<String>,

    #[command(flatten)]
    pub client: SshArgs,
}

#[derive(Subcommand, Debug)]
pub enum OrgRelayCmd {
    /// Print effective relay origins
    Show,
    /// Use this origin with the existing relay key and network policy
    Set {
        /// HTTPS origin for the private relay
        origin: String,
    },
    /// Restore the origins in the app profile
    Reset,
}

#[derive(Parser, Debug)]
pub struct JoinArgs {
    /// Use a specific gateway socket or Windows named pipe.
    #[arg(long)]
    pub socket: Option<String>,
    /// A saved herd through the relay, by its `aih conn list` name
    #[arg(long, short = 'r', value_name = "NAME", conflicts_with = "socket")]
    pub remote: Option<String>,
    /// Approve a pending request without generating a new QR code.
    #[arg(long)]
    pub pair: bool,
}

/// Arguments for the vnc-proxy subcommand
#[derive(Parser, Debug)]
pub struct VncProxyArgs {
    /// The macOS account the login uses
    #[arg(long, short = 'u')]
    pub user: String,

    /// The account password. Prefer $AIH_VNC_PASSWORD or --password-stdin so it
    /// stays out of the process list and shell history.
    #[arg(long)]
    pub password: Option<String>,

    /// Read the password from stdin (one line)
    #[arg(long, conflicts_with = "password")]
    pub password_stdin: bool,

    /// Where viewers connect (default 127.0.0.1:0, the port is printed)
    #[arg(long, short = 'l', default_value = "127.0.0.1:0")]
    pub listen: String,

    /// The real Screen Sharing endpoint to log in to
    #[arg(long, default_value = "127.0.0.1:5900")]
    pub target: String,
}

#[cfg(unix)]
#[derive(clap::Args, Debug)]
#[command(
    after_help = "Anyone with the complete URL can open it in a browser. Keep the URL private.
To download a single file, copy its URL and run aih share -g on the receiving machine."
)]
pub struct ShareArgs {
    /// Download a file from the clipboard URL, a quoted URL, or - for stdin
    #[arg(short = 'g', long, value_name = "URL", num_args = 0..=1, conflicts_with_all = ["path", "expires"])]
    pub get: Option<Option<String>>,
    /// Save the download under a different name. Existing files are never overwritten
    #[arg(short, long, value_name = "FILE", requires = "get")]
    pub output: Option<std::path::PathBuf>,
    /// File or directory to share (use ./list for a directory named list)
    pub path: Option<std::path::PathBuf>,
    #[command(subcommand)]
    pub action: Option<ShareAction>,
    /// Lifetime, for example 30m, 2h or 1d (maximum 7d)
    #[arg(long, default_value = "24h")]
    pub expires: String,
    /// Running gateway's local socket
    #[arg(long, global = true)]
    pub socket: Option<String>,
}
#[cfg(unix)]
#[derive(Subcommand, Debug)]
pub enum ShareAction {
    /// List shares without bearer URLs
    #[command(alias = "l")]
    List,
    /// Print an existing share's bearer URL
    Url {
        /// Share ID from aih share list
        id: String,
    },
    /// Revoke a share and close its sessions
    Revoke {
        /// ID from the list command
        id: String,
    },
}

#[cfg(test)]
mod web_tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn share_download_sources_and_conflicts() {
        let parse = |args: &[&str]| {
            Args::try_parse_from(["aih", "share"].into_iter().chain(args.iter().copied()))
        };
        for flag in ["-g", "--get"] {
            for url in [None, Some("-"), Some("https://share.aiherd.dev/#example")] {
                let mut args = vec![flag];
                args.extend(url);
                args.extend(["-o", "copy"]);
                let Some(Command::Share(parsed)) = parse(&args).unwrap().command else {
                    panic!()
                };
                assert_eq!(parsed.get, Some(url.map(String::from)));
                assert_eq!(parsed.output, Some("copy".into()));
            }
            assert!(parse(&[flag, "url", "file"]).is_err());
            assert!(parse(&[flag, "url", "--expires", "1h"]).is_err());
        }
        assert!(parse(&["--output", "file"]).is_err());
        let Some(Command::Share(parsed)) = parse(&["--socket", "local", "list"]).unwrap().command
        else {
            panic!()
        };
        assert!(matches!(parsed.action, Some(ShareAction::List)));
    }

    #[test]
    fn vnc_tunnel_only_accepts_options_the_forwarder_uses() {
        let parsed = Args::try_parse_from([
            "aih",
            "vnc-tunnel",
            "saved-herd",
            "--port",
            "5999",
            "--no-open",
        ])
        .unwrap();
        assert!(
            matches!(parsed.command, Some(Command::VncTunnel(VncTunnelArgs {
            herd: Some(herd), port: Some(5999), no_open: true,
        })) if herd == "saved-herd")
        );
        for ignored in [
            "--enable",
            "--disable",
            "--password-stdin",
            "--verbose",
            "--url",
        ] {
            assert!(Args::try_parse_from(["aih", "vnc-tunnel", "saved-herd", ignored]).is_err());
        }
    }

    #[test]
    fn git_passes_native_options_to_git() {
        for tail in [
            vec![
                "clone",
                "--depth",
                "1",
                "--",
                "herd:project",
                "local project",
            ],
            vec!["-C", "local project", "-c", "fetch.prune=true", "fetch"],
        ] {
            let args = Args::try_parse_from(["aih", "git"].into_iter().chain(tail.iter().copied()))
                .unwrap();
            match args.command.unwrap() {
                Command::Git(tool) => assert_eq!(tool.args, tail),
                _ => panic!("git must not be delegated to the terminal sidecar"),
            }
        }
    }

    #[test]
    fn pane_parses_locally_and_under_remote() {
        let args = Args::try_parse_from(["aih", "pane", "ttys3", "--history"]).unwrap();
        match args.command.unwrap() {
            Command::Pane { args, local, .. } => {
                assert_eq!(args.tty.as_deref(), Some("ttys3"));
                assert!(args.history);
                assert_eq!(local, aih::web::default_socket_path());
            }
            _ => panic!("pane must not be delegated to the terminal sidecar"),
        }
        let args = Args::try_parse_from([
            "aih",
            "remote",
            "mmic",
            "pane",
            "cursor-agent-ab12",
            "--json",
        ])
        .unwrap();
        match args.command.unwrap() {
            Command::Remote {
                name,
                command: RemoteCmd::Pane(p),
            } => {
                assert_eq!(name, "mmic");
                assert_eq!(p.tty.as_deref(), Some("cursor-agent-ab12"));
                assert!(p.json);
            }
            _ => panic!("remote pane must not be delegated to the terminal sidecar"),
        }
        for argv in [
            &["aih", "pane", "-r", "mmic", "ttys3"][..],
            &["aih", "pane", "ttys3", "--remote", "mmic"],
        ] {
            match Args::try_parse_from(argv).unwrap().command.unwrap() {
                Command::Pane { args, remote, .. } => {
                    assert_eq!(remote.as_deref(), Some("mmic"));
                    assert_eq!(args.tty.as_deref(), Some("ttys3"));
                }
                _ => panic!("pane -r must stay the pane command"),
            }
        }
        assert!(matches!(
            Args::try_parse_from(["aih", "pane"]).unwrap().command,
            Some(Command::Pane { remote: None, .. })
        ));
        assert!(Args::try_parse_from(["aih", "pane", "-r", "mmic", "--local", "x.sock"]).is_err());
        let args = Args::try_parse_from(["aih", "remote", "mmic", "pane"]).unwrap();
        assert!(matches!(
            args.command,
            Some(Command::Remote {
                command: RemoteCmd::Pane(PaneArgs { tty: None, .. }),
                ..
            })
        ));
    }

    #[test]
    fn bare_aih_shows_status_but_gateway_flags_still_serve() {
        let bare = parse_cli(["aih".into()].into_iter());
        assert!(
            matches!(bare.command, Some(Command::Status { socket, remote: None, json: false })
            if socket == aih::web::default_socket_path())
        );

        let gateway = parse_cli(["aih".into(), "--terminal".into()].into_iter());
        assert!(gateway.command.is_none() && gateway.serve.terminal);
    }

    #[test]
    fn status_reads_the_selected_herd_without_a_sidecar() {
        let args =
            Args::try_parse_from(["aih", "status", "--json", "--socket", "custom-herd"]).unwrap();
        match args.command.unwrap() {
            Command::Status { socket, json, .. } => {
                assert_eq!(socket, "custom-herd");
                assert!(json);
            }
            _ => panic!("status must not be delegated to the terminal sidecar"),
        }
        let args = Args::try_parse_from(["aih", "status"]).unwrap();
        assert!(
            matches!(args.command, Some(Command::Status { socket, json: false, .. })
            if socket == aih::web::default_socket_path())
        );
    }
}

#[derive(clap::Args, Debug)]
pub struct ExposeArgs {
    /// Running gateway's local socket or Windows named pipe
    #[arg(long, global = true)]
    pub socket: Option<String>,
    #[command(subcommand)]
    pub action: ExposeAction,
}
#[derive(Subcommand, Debug)]
pub enum ExposeAction {
    /// Create a capability (includes writable endpoints; stops on herd restart)
    Create {
        /// Print an aih+expose link for older CLI clients instead of the browser URL
        #[arg(long)]
        native: bool,
        /// Fixed upstream HTTP URL (e.g. http://localhost:3000)
        upstream: String,
        /// Lifetime, for example 30m, 2h or 1d (maximum 7d)
        #[arg(long, default_value = "24h")]
        expires: String,
    },
    /// List exposed services without capability links
    #[command(alias = "l")]
    List,
    /// Disable a capability and close all its connections
    Revoke {
        /// ID from the list command
        id: String,
    },
    /// Access an exposed service through a local HTTP listener
    Connect {
        /// Capability link returned by aih expose create
        link: String,
        /// Listener port or IP:port (a bare port binds to 127.0.0.1)
        #[arg(long, default_value = "8080")]
        listen: String,
    },
}

#[derive(clap::Args, Debug)]
pub struct TalkArgs {
    /// Running gateway's local socket or Windows named pipe
    #[arg(long, global = true)]
    pub socket: Option<String>,
    #[command(subcommand)]
    pub action: TalkAction,
}
#[derive(Subcommand, Debug)]
pub enum TalkAction {
    /// Create a temporary guest room and print its invitation and room ID as JSON
    Start {
        /// Room title shown to guests
        #[arg(long)]
        title: String,
        /// Public room description shown to guests
        #[arg(long, default_value = "")]
        description: String,
        /// Lifetime, for example 30m, 2h or 1d (maximum 7d)
        #[arg(long, default_value = "1h")]
        expires: String,
        /// OS isolation: auto permits unavailable isolation; required refuses it
        #[arg(long, default_value = "auto", value_parser = ["auto", "required"])]
        sandbox: String,
        /// talk allows guest questions; watch only shares the published session
        #[arg(long, default_value = "talk", value_parser = ["talk", "watch"])]
        mode: String,
        /// Include session history (publish it before delivering the invitation).
        #[arg(long, default_value = "all", value_parser = ["all", "none"])]
        history: String,
    },
    /// Publish or follow an explicit public session-history export.
    Session {
        #[command(subcommand)]
        action: TalkSessionAction,
    },
    /// Wait for the next guest question and print its delivery as JSON
    Next {
        /// Room ID returned by aih talk start
        id: String,
        /// Maximum wait (e.g. 45s or 2m); expiry exits 124, omitted waits indefinitely
        #[arg(long)]
        deadline: Option<String>,
    },
    /// Reply using stdin JSON with request_id, lease, generation and text
    Reply {
        /// Room ID returned by aih talk start
        id: String,
        /// After replying, wait for the next delivery; send acknowledgement to stderr
        #[arg(long)]
        next: bool,
    },
    /// Print the room's state and private control details as JSON
    Status {
        /// Room ID returned by aih talk start
        id: String,
    },
    /// Close the room and revoke its invitation
    Stop {
        /// Room ID returned by aih talk start
        id: String,
    },
    /// Post a Markdown message to the room as its owner; `-` reads it from stdin.
    Say {
        /// Room ID returned by aih talk start
        id: String,
        /// Markdown message; - reads UTF-8 text from stdin
        text: String,
    },
    /// Push the room's expiry later, up to 7d after it started.
    Extend {
        /// Room ID returned by aih talk start
        id: String,
        /// Added lifetime in whole seconds, optionally using s, m, h or d (e.g. 30m)
        #[arg(long)]
        by: String,
    },
}
#[derive(Subcommand, Debug)]
pub enum TalkSessionAction {
    /// Validate stdin JSON and atomically replace an export in a dedicated private directory.
    Write {
        /// Destination JSON file in a dedicated private directory
        #[arg(long)]
        file: std::path::PathBuf,
    },
    /// Atomically publish a complete JSON history export, preserving message IDs.
    Publish {
        /// Room ID returned by aih talk start
        id: String,
        /// Complete session-history JSON export to publish
        #[arg(long)]
        file: std::path::PathBuf,
    },
    /// Follow atomic replacements of a JSON export until stopped or the room expires.
    Follow {
        /// Room ID returned by aih talk start
        id: String,
        /// Session-history JSON export to watch for atomic replacements
        #[arg(long)]
        file: std::path::PathBuf,
    },
}

#[cfg(test)]
mod help_tests {
    use super::*;
    use clap::CommandFactory;

    fn check_help(command: &mut clap::Command, path: &str) {
        if command.is_hide_set() {
            return;
        }
        assert!(
            command
                .get_about()
                .is_some_and(|text| !text.to_string().trim().is_empty()),
            "{path} needs a command description"
        );
        for arg in command.get_arguments().filter(|arg| !arg.is_hide_set()) {
            assert!(
                arg.get_help()
                    .is_some_and(|text| !text.to_string().trim().is_empty()),
                "{path}: {} needs an argument description",
                arg.get_id()
            );
        }
        assert!(
            command.render_help().to_string().contains("Usage:"),
            "{path}"
        );
        assert!(
            command.render_long_help().to_string().contains("Usage:"),
            "{path}"
        );
        for child in command.get_subcommands_mut() {
            let child_path = format!("{path} {}", child.get_name());
            check_help(child, &child_path);
        }
    }

    #[test]
    fn every_visible_command_and_argument_has_help() {
        let mut command = Args::command();
        command.build();
        let name = command.get_name().to_owned();
        check_help(&mut command, &name);
    }
}
