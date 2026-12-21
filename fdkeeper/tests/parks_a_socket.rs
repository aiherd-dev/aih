//! A socket kept under a key outlives the connection that kept it, comes back
//! with its byte stream intact, and is closed once it sits orphaned past the
//! TTL — the peer sees EOF rather than waiting on it forever.
//!
//! ⚠️ Needs the sandbox off — the keeper's own `bind` is denied inside it.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

use aih_fdkeeper::Keeper;

#[test]
fn a_parked_socket_resumes_and_then_expires() {
    let dir = std::env::temp_dir().join(format!("fdkeeper-sock-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("k.sock");
    std::env::set_var("AIH_FDKEEPER_SOCK", &sock);
    let mut daemon = std::process::Command::new(env!("CARGO_BIN_EXE_aih-fdkeeper"))
        .arg(&sock)
        .env("AIH_FDKEEPER_SOCK", &sock)
        .env("AIH_FDKEEPER_SOCKET_TTL_MS", "300")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let up = Instant::now() + Duration::from_secs(5);
    while Instant::now() < up && std::os::unix::net::UnixStream::connect(&sock).is_err() {
        std::thread::sleep(Duration::from_millis(10));
    }

    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let ours = TcpStream::connect(l.local_addr().unwrap()).unwrap();
    let (mut peer, _) = l.accept().unwrap();
    peer.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

    let first = Keeper::connect().unwrap();
    // A VNC replay window exceeds the keeper's legacy 1 MiB metadata limit.
    let mut saved = b"vnc\ntag\n".to_vec();
    saved.resize(5 * 1024 * 1024, 42);
    first.keep_as("vnc:t", ours.as_fd(), &saved).unwrap();
    drop(ours);
    first.disconnect();
    peer.write_all(b"while nobody read").unwrap();

    let second = Keeper::connect().unwrap();
    let wait = Instant::now() + Duration::from_secs(2);
    while !second
        .orphans("tag")
        .unwrap()
        .contains(&"vnc:t".to_string())
    {
        assert!(Instant::now() < wait, "never orphaned");
        std::thread::sleep(Duration::from_millis(10));
    }
    let (fd, meta) = second.take("vnc:t").unwrap();
    assert_eq!(meta, saved);
    let mut back = TcpStream::from(fd);
    let mut got = [0u8; 17];
    back.read_exact(&mut got).unwrap();
    assert_eq!(&got, b"while nobody read");
    back.write_all(b"ok").unwrap();
    let mut two = [0u8; 2];
    peer.read_exact(&mut two).unwrap();
    assert_eq!(&two, b"ok");

    // A taken entry does not expire while its taker holds the connection.
    std::thread::sleep(Duration::from_millis(700));
    assert!(second.orphans("").unwrap().is_empty());
    drop(back);
    second.disconnect();

    // Orphaned again, past the TTL: the keeper's copy is the last, so it closing is EOF.
    let mut rest = Vec::new();
    peer.read_to_end(&mut rest).unwrap();
    assert!(rest.is_empty());

    let _ = daemon.kill();
    let _ = daemon.wait();
    let _ = std::fs::remove_dir_all(&dir);
}
