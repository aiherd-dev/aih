#![cfg(windows)]
// Compile the exact production helper in its own integration target; the full
// remote library test suite contains unrelated Unix-only tests on Windows.
#[path = "../src/windows/service_peer.rs"]
mod service_peer;
