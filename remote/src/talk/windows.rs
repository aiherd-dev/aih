//! Duplicate the retained listener into a supervised Windows worker. Control IPC
//! uses anonymous child pipes; guest HTTP never carries controller commands.
use super::{Input, Worker};
use std::{
    io,
    os::windows::io::{AsRawSocket, FromRawSocket},
};
use windows_sys::Win32::Networking::WinSock::*;

pub async fn spawn(listener: &std::net::TcpListener) -> io::Result<Worker> {
    let mut cmd = tokio::process::Command::new(std::env::current_exe()?);
    cmd.arg("__talk-worker")
        .env_clear()
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .kill_on_drop(true);
    if let Some(root) = std::env::var_os("SystemRoot") {
        cmd.env("SystemRoot", &root).current_dir(root);
    }
    if let Some(kind) = std::env::var_os("AIHERD_HERD_TYPE") {
        cmd.env("AIHERD_HERD_TYPE", kind);
    }
    let mut child = cmd.spawn()?;
    // Closing the gateway's job handle kills the worker even on supervisor crash.
    let lifetime = crate::owned_pane::Job::for_process(
        child
            .raw_handle()
            .ok_or_else(|| io::Error::other("missing worker handle"))?,
    )?;
    let input = Box::new(
        child
            .stdout
            .take()
            .ok_or_else(|| io::Error::other("missing worker output"))?,
    );
    let mut output = Box::new(
        child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("missing worker input"))?,
    );
    let mut info: WSAPROTOCOL_INFOW = unsafe { std::mem::zeroed() };
    if unsafe {
        WSADuplicateSocketW(
            listener.as_raw_socket() as SOCKET,
            child.id().unwrap(),
            &mut info,
        )
    } != 0
    {
        return Err(io::Error::from_raw_os_error(unsafe { WSAGetLastError() }));
    }
    // The structure is zero initialized and consumed only by the same executable
    // architecture. It is sent privately after spawn, never in the command line.
    let bytes = unsafe {
        std::slice::from_raw_parts(
            (&info as *const WSAPROTOCOL_INFOW).cast::<u8>(),
            std::mem::size_of_val(&info),
        )
    }
    .to_vec();
    super::super::worker::write_frame(&mut output, &bytes).await?;
    Ok(Worker {
        child,
        input,
        output,
        lifetime,
    })
}

pub async fn inherited_listener(input: &mut Input) -> io::Result<std::net::TcpListener> {
    let bytes: Vec<u8> = super::super::worker::read_frame(input).await?;
    let mut info: WSAPROTOCOL_INFOW = unsafe { std::mem::zeroed() };
    if bytes.len() != std::mem::size_of_val(&info) {
        return Err(io::Error::other("invalid inherited listener"));
    }
    unsafe {
        let mut startup: WSADATA = std::mem::zeroed();
        let code = WSAStartup(0x202, &mut startup);
        if code != 0 {
            return Err(io::Error::from_raw_os_error(code));
        }
        std::ptr::copy_nonoverlapping(
            bytes.as_ptr(),
            (&mut info as *mut WSAPROTOCOL_INFOW).cast::<u8>(),
            bytes.len(),
        );
        let socket = WSASocketW(
            FROM_PROTOCOL_INFO,
            FROM_PROTOCOL_INFO,
            FROM_PROTOCOL_INFO,
            &info,
            0,
            WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT,
        );
        if socket == INVALID_SOCKET {
            return Err(io::Error::from_raw_os_error(WSAGetLastError()));
        }
        let listener = std::net::TcpListener::from_raw_socket(socket as _);
        listener.set_nonblocking(true)?;
        Ok(listener)
    }
}
