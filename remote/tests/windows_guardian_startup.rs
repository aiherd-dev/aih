#![cfg(windows)]
// Compile the exact production startup code and its native fixtures separately
// from the full gateway library suite. The fixtures start no herd or relay.
pub use aih::{error, local_transport, tunnel, web};
#[allow(dead_code)]
#[path = "../src/windows/ssh_guardian.rs"]
mod guardian;
