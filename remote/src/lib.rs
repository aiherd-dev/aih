pub mod access_link;
#[cfg(feature = "gateway")]
pub mod account_admission;
#[cfg(feature = "gateway")]
pub mod awake;
#[cfg(feature = "gateway")]
pub mod chromeprofile;
#[cfg(feature = "gateway")]
pub mod chromerelay;
pub mod cli_output;
pub mod client;
pub mod connection;
#[cfg(feature = "gateway")]
pub mod connlog;
pub mod credentials;
#[cfg(target_os = "linux")]
#[cfg(feature = "gateway")]
mod desktop_bridge;
pub mod error;
pub mod hostinfo;
#[cfg(feature = "gateway")]
pub mod http_backend;
#[cfg(feature = "gateway")]
pub mod inbox;
#[cfg(feature = "gateway")]
pub mod invite;
#[cfg(feature = "gateway")]
pub mod latency;
#[cfg(target_os = "macos")]
#[cfg(feature = "gateway")]
pub mod launchd_service;
#[cfg(feature = "gateway")]
pub mod mailbox;
#[cfg(target_os = "linux")]
#[cfg(feature = "gateway")]
pub mod migration;
pub mod notice;
#[cfg(feature = "gateway")]
pub mod notification;
#[cfg(feature = "gateway")]
pub mod oauth_entry;
pub mod ohttp;
pub mod org_relay;
#[cfg_attr(windows, path = "windows/owned_pane.rs")]
#[cfg(feature = "gateway")]
pub mod owned_pane;
pub mod pane_cli;
pub mod pane_id;
pub mod paste_image;
#[cfg(feature = "gateway")]
mod private_record;
#[cfg(feature = "gateway")]
pub mod proc_monitor;
#[cfg(feature = "gateway")]
pub mod push;
#[cfg(feature = "gateway")]
pub mod qr;
#[cfg(feature = "gateway")]
mod rdp_desktop;
#[cfg(any(target_os = "linux", all(unix, test)))]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
#[cfg(feature = "gateway")]
mod rdp_gnome;
#[cfg(target_os = "linux")]
#[cfg(feature = "gateway")]
mod rdp_linux;
#[cfg(target_os = "linux")]
#[cfg(feature = "gateway")]
mod rdp_xrdp;
#[cfg(feature = "gateway")]
pub mod rdpproxy;
#[cfg(feature = "gateway")]
pub mod rdprelay;
pub mod relay_admission;
pub mod relay_client;
mod relay_directory;
mod relay_location;
mod relay_record;
mod relay_recovery;
mod relay_route;
pub mod relay_seed;
#[cfg(feature = "gateway")]
pub mod serve_restore;
#[cfg(windows)]
#[path = "windows/sftp_server.rs"]
#[cfg(feature = "gateway")]
pub mod sftp_server;
#[cfg(feature = "gateway")]
pub mod sidecar;
pub mod ssh_client;
#[cfg(windows)]
#[path = "windows/ssh_guardian.rs"]
#[cfg(feature = "gateway")]
pub mod ssh_guardian;
pub mod sshrelay;
mod tailnet;
pub mod tailscale;
#[cfg(feature = "gateway")]
pub mod trace_buf;
#[cfg(feature = "gateway")]
pub mod traffic;
#[cfg(feature = "gateway")]
pub mod tunnel;
#[cfg(feature = "gateway")]
pub mod ui_bridge;
#[cfg(target_os = "linux")]
#[cfg(feature = "gateway")]
pub mod user_service;
pub mod util;
pub mod vnclog;
pub mod vncproxy;
#[cfg(feature = "gateway")]
pub mod vncrelay;
#[cfg(feature = "gateway")]
pub mod web;
pub mod wire;

pub mod local_transport;
pub mod shutdown;

#[cfg(windows)]
#[path = "windows/service.rs"]
#[cfg(feature = "gateway")]
pub mod windows_service;

pub mod terminal;
#[cfg(feature = "gateway")]
mod terminal_replies;

#[cfg(unix)]
#[cfg(feature = "gateway")]
pub mod share;

#[cfg(feature = "gateway")]
pub mod byte_stream;
pub mod capability;
#[cfg(feature = "gateway")]
pub mod expose;

#[cfg(feature = "gateway")]
pub mod talk;

pub mod status;
