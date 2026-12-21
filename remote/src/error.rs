use thiserror::Error;

#[derive(Error, Debug)]
pub enum AppError {
    #[error("tmux is not running or not accessible")]
    TmuxNotRunning,

    #[error("tmux command failed: {0}")]
    TmuxCommandFailed(String),

    #[error("pane not found: {0}")]
    PaneNotFound(String),

    #[error("no tmux sessions found")]
    NoSessions,

    #[error("multiple panes found, please specify target: {0}")]
    MultiplePanes(String),

    #[error("invalid regex pattern: {0}")]
    InvalidRegex(#[from] regex::Error),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("user cancelled")]
    UserCancelled,

    #[error("filesystem watcher error: {0}")]
    WatcherError(String),

    #[error("kqueue process monitor error: {0}")]
    KqueueError(String),

    #[error("HTTP server error: {0}")]
    HttpError(String),

    /// Talking *to* a server, not being one — carries its own full sentence so
    /// the CLI doesn't prefix a client-side failure with "HTTP server error".
    #[error("{0}")]
    Client(String),

    #[error("iTerm2 is not running or not accessible")]
    ITerm2NotRunning,

    #[error("iTerm2 command failed: {0}")]
    ITerm2CommandFailed(String),

    #[error("Terminal.app is not running or not accessible")]
    AppleTerminalNotRunning,

    #[error("Terminal.app command failed: {0}")]
    AppleTerminalCommandFailed(String),

    #[error("cmux is not running or not accessible")]
    CmuxNotRunning,

    #[error("cmux command failed: {0}")]
    CmuxCommandFailed(String),

    #[error("cmux is temporarily unavailable (no capability token — is cmux running?)")]
    CmuxUnavailable,

    #[error("Ghostty is not running or not accessible")]
    GhosttyNotRunning,

    #[error("Ghostty command failed: {0}")]
    GhosttyCommandFailed(String),

    #[error("Orca command failed: {0}")]
    OrcaCommandFailed(String),

    #[error("zellij command failed: {0}")]
    ZellijCommandFailed(String),

    #[error("model error: {0}")]
    Model(String),

    #[error("{1} is a {0} terminal; restart {0} with CDP to read it")]
    EditorNeedsCdp(&'static str, String),

    #[error("{0} not supported by this terminal backend")]
    Unsupported(String),

    #[error("owned pty error: {0}")]
    OwnedPty(String),
}

pub type Result<T> = std::result::Result<T, AppError>;
