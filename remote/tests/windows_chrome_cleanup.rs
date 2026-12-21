//! Exercise the exact production cleanup helper against real Windows file locks.
#![cfg(windows)]

#[path = "../src/windows/chrome_cleanup.rs"]
mod cleanup;
