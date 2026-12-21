//! The daemon. Binds the socket and holds fds; see the crate docs.

use std::io::Write;

fn fail(error: impl std::fmt::Display) -> ! {
    let _ = writeln!(std::io::stderr().lock(), "aih-fdkeeper: {error}");
    std::process::exit(1)
}

fn main() {
    // The path on argv, not just in the environment: it is how a test rig's
    // keeper is told apart from the real one in a process list.
    let path = std::env::args()
        .nth(1)
        .unwrap_or_else(|| aih_fdkeeper::validated_socket_path().unwrap_or_else(|e| fail(e)));
    let listener = match aih_platform::bind_private_unix(std::path::Path::new(&path)) {
        Ok(l) => l,
        Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {
            // Someone answering is the winner of a two-herd race, and we are
            // done. A full backlog is also a live winner; never block on it.
            return;
        }
        Err(error) => fail(format!("bind {path}: {error}")),
    };
    listener.set_nonblocking(false).unwrap_or_else(|e| fail(e));
    aih_fdkeeper::serve(listener);
}
