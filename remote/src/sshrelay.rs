//! SSH channel packets shared by the herd and its clients.
pub use aih_sshwire::*;

#[cfg(feature = "gateway")]
mod gateway;
#[cfg(feature = "gateway")]
pub use gateway::*;
