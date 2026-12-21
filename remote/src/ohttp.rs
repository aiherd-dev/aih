//! Shared OHTTP headers and client framing.
use std::time::{SystemTime, UNIX_EPOCH};

/// The header a dispatched inner request carries to say which credential
/// opened it. Stripped off anything a client sent, so it cannot be claimed.
pub const DEVICE_HEADER: &str = "x-aih-device";
/// The rekey directive (§2), on the sealed response: the secret to switch to,
/// optionally followed by the routing id to send it to.
pub const REKEY_HEADER: &str = "aih-rekey";
pub const LOCATION_HEADER: &str = "aih-location";
pub const STREAM_HEARTBEAT_HEADER: &str = "aih-stream-heartbeat";
pub const STREAM_HEARTBEAT_SECS: u64 = 5;
pub(crate) const VNC_RESUME_HEADER: &str = "aih-vnc-resume";
pub const LOCATION_VERSION_HEADER: &str = "aih-location-version";

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub use aih_ohttp::client::{
    client_request, client_response, ClientRequest, StreamFrame, StreamReader,
};

#[cfg(feature = "gateway")]
mod gateway;
#[cfg(feature = "gateway")]
pub use gateway::*;
