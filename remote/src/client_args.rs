use clap::{Parser, Subcommand};

#[derive(Parser, Debug)]
pub struct SshArgs {
    /// Saved herd name; omitted selects the only herd or offers an interactive picker
    pub herd: Option<String>,

    /// Be the ProxyCommand: SSH on stdin/stdout, packets through the relay
    #[arg(long, short = 'c')]
    pub connect: bool,

    /// List the shells the herd kept
    #[arg(long, short = 'l')]
    pub list: bool,

    /// Relay base URL, for a herd the app never saw (with --secret)
    #[arg(long)]
    pub url: Option<String>,

    /// Paired device secret, hex (with --url)
    #[arg(long)]
    pub secret: Option<String>,

    /// Herd routing ID for the paired device credential
    #[arg(long)]
    pub id: Option<String>,

    /// Reattach to a shell the herd kept when its last session dropped, by
    /// tty (`ttys012`). With no tty, the newest one.
    #[arg(long, short = 'a', num_args = 0..=1, default_missing_value = "")]
    pub attach: Option<String>,

    /// Start a new shell without offering the kept ones
    #[arg(long, short = 'n', conflicts_with = "attach")]
    pub new: bool,

    /// Passed to ssh: options before the destination, a command after
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub args: Vec<String>,
}

#[derive(Subcommand, Debug)]
pub enum ConnectionCmd {
    /// Saved herds, with what the relay's records say about each
    #[command(alias = "l")]
    List {
        /// The same rows as a JSON array
        #[arg(long)]
        json: bool,
    },
    /// Request pairing from a link and save the herd after approval
    #[cfg_attr(
        target_os = "macos",
        command(
            after_help = "AIH_KEYCHAIN selects an existing Keychain file and its own connection list. Set it for later commands that use the saved connection."
        )
    )]
    Add {
        /// Pairing link; - reads stdin, omitted reads the clipboard
        link: Option<String>,
        /// Name the row yourself instead of taking the herd's hostname
        #[arg(long)]
        name: Option<String>,
    },
    /// Rename a saved herd; the credential stays, `aih ssh <new>` works at once
    Rename {
        /// Current saved herd name
        old: String,
        /// New name for the saved herd
        new: String,
    },
    /// Forget a saved herd and its credential here
    Rm {
        /// Saved herd name to remove (does not revoke access on that herd)
        name: String,
    },
}

#[derive(Subcommand, Debug)]
pub enum RemoteCmd {
    /// Show one of the herd's panes. No tty: list them
    ///
    /// Interactive: Ctrl-V or Ctrl-] v pastes a local clipboard image to the
    /// selected herd without Enter. Ctrl-] d detaches; Ctrl-] s switches panes.
    Pane(PaneArgs),
}

#[derive(Parser, Debug)]
pub struct PaneArgs {
    /// The pane's tty (`ttys012`) or panel key, as the list prints it
    pub tty: Option<String>,
    /// Print the pane's stitched history instead of its screen
    #[arg(long)]
    pub history: bool,
    /// Print the pane list, screen or history as JSON
    #[arg(long)]
    pub json: bool,
}

/// Everything after the subcommand goes to the tool untouched.
#[derive(Parser, Debug)]
pub struct ToolArgs {
    /// Arguments passed to the installed tool; use saved herd names as SSH hosts
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub args: Vec<String>,
}

/// Arguments for VNC through an SSH port forward.
#[derive(Parser, Debug)]
pub struct VncTunnelArgs {
    /// Saved herd name; optional when exactly one relay herd is saved
    pub herd: Option<String>,

    /// Local port for the viewer (default: an available port)
    #[arg(long, short = 'p')]
    pub port: Option<u16>,

    /// Print the VNC address without opening a viewer
    #[arg(long)]
    pub no_open: bool,
}

/// Arguments for the vnc subcommand
#[derive(Parser, Debug)]
pub struct VncArgs {
    /// The herd, as `aih ssh` names it
    pub herd: Option<String>,

    /// Local port to forward (default: a free one, never 5900)
    #[arg(long, short = 'p')]
    pub port: Option<u16>,

    /// Print the vnc:// URL instead of opening Screen Sharing.app
    #[arg(long)]
    pub no_open: bool,

    /// Log every RFB message both ways (sets AIH_VNC_VERBOSE) — a debugging
    /// switch; a live session is thousands of messages.
    #[arg(long, short = 'v')]
    pub verbose: bool,

    /// Enable the herd's desktop backend. Apple Screen Sharing prompts for
    /// macOS credentials; GNOME needs no credentials to enable VNC.
    #[arg(long, conflicts_with = "disable")]
    pub enable: bool,

    /// Disarm the herd, forgetting the stored credentials.
    #[arg(long)]
    pub disable: bool,

    /// The macOS account `--enable` logs in as
    #[arg(long, short = 'u')]
    pub user: Option<String>,

    /// The account password for `--enable`. Prefer --password-stdin so it stays
    /// out of the process list and shell history.
    #[arg(long)]
    pub password: Option<String>,

    /// Read the `--enable` password from stdin (one line)
    #[arg(long, conflicts_with = "password", requires_all = ["enable", "user"])]
    pub password_stdin: bool,

    /// The herd's own VNC endpoint `--enable` logs into (default 127.0.0.1:5900)
    #[arg(long)]
    pub vnc_target: Option<String>,

    /// Explicit relay base URL (with --secret and, for paired devices, --id)
    #[arg(long)]
    pub url: Option<String>,
    /// Paired device secret as 64 hexadecimal characters (with --url)
    #[arg(long)]
    pub secret: Option<String>,
    /// Herd routing ID for the paired device credential
    #[arg(long)]
    pub id: Option<String>,
}

#[derive(Parser, Debug)]
pub struct RdpArgs {
    /// The herd, as `aih ssh` names it
    pub herd: Option<String>,

    /// Local port viewers connect to (default: a free one)
    #[arg(long, short = 'p')]
    pub port: Option<u16>,

    /// Print the address instead of opening the Windows App
    #[arg(long)]
    pub no_open: bool,

    /// Arm the herd: log into its RDP server with these credentials
    #[arg(long, conflicts_with = "disable")]
    pub enable: bool,

    /// List desktops installed on the herd and their IDs for --desktop
    #[arg(long, conflicts_with_all = ["enable", "disable"])]
    pub list_desktops: bool,

    /// Desktop ID from --list-desktops to set up for --enable
    #[arg(long, requires = "enable")]
    pub desktop: Option<String>,

    /// Separate Linux session backend (default: discover installed backend)
    #[arg(long, requires = "enable", value_parser = ["remote-login", "virtual", "manual"])]
    pub session_mode: Option<String>,

    /// Disarm the herd, forgetting the stored credentials.
    #[arg(long)]
    pub disable: bool,

    /// RDP account (Windows: HOST\user; GNOME: grdctl account; xrdp/KRDP: system account)
    #[arg(long, short = 'u')]
    pub user: Option<String>,

    /// Its password. Prefer --password-stdin so it stays out of the process
    /// list and shell history.
    #[arg(long)]
    pub password: Option<String>,

    /// Read the `--enable` password from stdin (one line)
    #[arg(long, conflicts_with = "password", requires_all = ["enable", "user"])]
    pub password_stdin: bool,

    /// The herd's own RDP endpoint `--enable` logs into (default
    /// 127.0.0.1:3389; GRD's user daemon takes 3390 when the system one
    /// holds 3389)
    #[arg(long)]
    pub rdp_target: Option<String>,

    /// Backend RDP security: auto, nla, or tls (TLS checks credentials on connection)
    #[arg(long, value_parser = ["auto", "nla", "tls"])]
    pub rdp_security: Option<String>,

    /// Explicit relay base URL (with --secret and, for paired devices, --id)
    #[arg(long)]
    pub url: Option<String>,
    /// Paired device secret as 64 hexadecimal characters (with --url)
    #[arg(long)]
    pub secret: Option<String>,
    /// Herd routing ID for the paired device credential
    #[arg(long)]
    pub id: Option<String>,
}
