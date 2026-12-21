//! Private local administration: Unix sockets or Windows named pipes.
/// Default Unix socket the server binds and clients probe. Fixed, per-user.
/// Must match `defaultSocketPath()` in mac/Sources/AiherdMac/Api.swift and
/// `remoteResolveScript` in mac/Sources/AiherdMac/RemoteTunnel.swift.
#[cfg(unix)]
pub fn default_socket_path() -> String {
    format!("{}/aiherd.sock", runtime_dir().trim_end_matches('/'))
}

#[cfg(unix)]
fn runtime_dir() -> String {
    #[cfg(target_os = "linux")]
    {
        aih_platform::runtime_candidate()
            .to_string_lossy()
            .into_owned()
    }
    #[cfg(not(target_os = "linux"))]
    {
        aih_platform::runtime_dir()
            .unwrap_or_else(|e| panic!("{e}"))
            .to_string_lossy()
            .into_owned()
    }
}

#[cfg(windows)]
pub fn default_socket_path() -> String {
    r"\\.\pipe\aiherd-service-AIHerd".into()
}

#[cfg(unix)]
pub use tokio::net::UnixStream as Stream;
#[cfg(unix)]
pub type OwnedSocket = std::os::fd::OwnedFd;
#[cfg(windows)]
pub type OwnedSocket = std::os::windows::io::OwnedSocket;
#[cfg(unix)]
pub async fn connect(path: &str) -> std::io::Result<Stream> {
    let stream = Stream::connect(path).await?;
    if stream.peer_cred()?.uid() != unsafe { libc::geteuid() } {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "local socket belongs to a different account",
        ));
    }
    Ok(stream)
}
#[cfg(windows)]
#[doc(hidden)]
#[path = "windows/service_peer.rs"]
pub mod service_peer;
#[cfg(windows)]
pub use win::*;
#[cfg(windows)]
mod win {
    use std::{
        fs::OpenOptions,
        io,
        os::windows::{fs::OpenOptionsExt, io::IntoRawHandle},
    };
    use tokio::net::windows::named_pipe::{NamedPipeClient, NamedPipeServer, ServerOptions};

    fn pipe_name(path: &str) -> io::Result<&str> {
        const PREFIX: &str = r"\\.\pipe\";
        let name = path.get(PREFIX.len()..).filter(|name| {
            // Windows scp.exe rewrites ProxyCommand backslashes to `//./pipe/`.
            path.get(..PREFIX.len())
                .is_some_and(|p| p.replace('/', r"\").eq_ignore_ascii_case(PREFIX))
                && !name.is_empty()
                && name.len() <= 200
                && name
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
        });
        name.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "a local Windows named pipe is required",
            )
        })
    }

    fn verify_service(name: &str, pid: u32, virtual_only: bool) -> io::Result<()> {
        use windows_service::{
            service::{ServiceAccess, ServiceState},
            service_manager::{ServiceManager, ServiceManagerAccess},
        };
        let denied =
            |error: windows_service::Error| io::Error::new(io::ErrorKind::PermissionDenied, error);
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .map_err(denied)?;
        let service = manager
            .open_service(
                name,
                ServiceAccess::QUERY_CONFIG | ServiceAccess::QUERY_STATUS,
            )
            .map_err(denied)?;
        let status = service.query_status().map_err(denied)?;
        let config = service.query_config().map_err(denied)?;
        if status.current_state != ServiceState::Running
            || status.process_id != Some(pid)
            || !config.account_name.is_some_and(|account| {
                if virtual_only {
                    account
                        .to_string_lossy()
                        .eq_ignore_ascii_case(&format!(r"NT SERVICE\{name}"))
                } else {
                    aih_platform::gateway_service_account(name, &account)
                }
            })
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "pipe server is not the registered AIHerd service",
            ));
        }
        Ok(())
    }

    pub async fn connect(path: &str) -> io::Result<NamedPipeClient> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OVERLAPPED, SECURITY_IDENTIFICATION,
        };
        let name = pipe_name(path)?;
        // GENERIC_WRITE includes FILE_CREATE_PIPE_INSTANCE. Authorized desktop
        // clients have data access only, never permission to impersonate a server.
        // Identification SQOS also prevents server-side impersonation of callers.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(2);
        let file = loop {
            match OpenOptions::new()
                .access_mode(0x12019b)
                .custom_flags(FILE_FLAG_OVERLAPPED)
                .security_qos_flags(SECURITY_IDENTIFICATION)
                .open(format!(r"\\.\pipe\{name}"))
            {
                Ok(file) => break file,
                // A connected instance briefly precedes the listener's next
                // instance. Concurrent dashboard requests must wait for that
                // handoff rather than fail as an unavailable gateway.
                Err(error)
                    if error.raw_os_error() == Some(231)
                        && tokio::time::Instant::now() < deadline =>
                {
                    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
                }
                Err(error) => return Err(error),
            }
        };
        let client = unsafe { NamedPipeClient::from_raw_handle(file.into_raw_handle())? };
        let mut pid = 0;
        if unsafe {
            windows_sys::Win32::System::Pipes::GetNamedPipeServerProcessId(
                client.as_raw_handle(),
                &mut pid,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if let Some(service) = name.strip_prefix("aiherd-capture-") {
            let expected = aih_platform::virtual_service_sid(service)?;
            let mut session = u32::MAX;
            if unsafe {
                windows_sys::Win32::System::Pipes::GetNamedPipeServerSessionId(
                    client.as_raw_handle(),
                    &mut session,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            if session != 0 || aih_platform::pipe_owner(&client)? != expected {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "desktop capture pipe is outside the isolated gateway account",
                ));
            }
            return Ok(client);
        }
        if let Some(owner) = name.strip_prefix("aiherd-worker-") {
            verify_service(&format!("{owner}-Shells"), pid, true)?;
            return Ok(client);
        }
        let own = aih_platform::user_sid()?;
        let same_user = aih_platform::process_sid(pid).ok().as_deref() == Some(own.as_str());
        // Standard desktop users cannot necessarily open a LocalService token.
        // SCM supplies its account and running PID without exposing credentials.
        let prefix = "aiherd-service-";
        let service_pipe = name
            .get(..prefix.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(prefix));
        // Service children use account-private endpoints before SCM reports
        // Running. Only their configured exact base/sibling names qualify;
        // a desktop process cannot claim this exception through environment.
        let service_internal = same_user
            && std::env::var("AIHERD_DESKTOP_SERVICE_PIPE")
                .ok()
                .is_some_and(|base| {
                    let Some(service) = base.strip_prefix(r"\\.\pipe\aiherd-service-") else {
                        return false;
                    };
                    (own == "S-1-5-19"
                        || aih_platform::virtual_service_sid(service).ok().as_deref()
                            == Some(own.as_str()))
                        && [
                            base.clone(),
                            format!("{base}-tty"),
                            format!("{base}-ssh-guardian"),
                        ]
                        .iter()
                        .any(|allowed| path.eq_ignore_ascii_case(allowed))
                });
        if service_pipe && !service_internal {
            // Reserve this namespace even when a fake server has the desktop
            // caller's SID. C# and the Rust bridge must enforce the same SCM
            // identity after each independent pipe open.
            match verify_service(&name[prefix.len()..], pid, false) {
                Ok(()) => return Ok(client),
                Err(public_error) => {
                    // A privileged upgrade checks a retained guardian whose PID
                    // deliberately differs from the current SCM gateway. The
                    // environment selects only an exact sibling; independent
                    // SCM/token/protected-image checks establish its identity.
                    if let Some(service) = std::env::var("AIHERD_DESKTOP_SERVICE_PIPE")
                        .ok()
                        .and_then(|base| {
                            super::service_peer::selected_guardian_service(path, &base)
                        })
                    {
                        if super::service_peer::elevated_administrator()? {
                            super::service_peer::verify_guardian(&service, pid)?;
                            return Ok(client);
                        }
                    }
                    return Err(public_error);
                }
            }
        }
        if same_user {
            return Ok(client);
        }
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "named pipe belongs to a different account",
        ))
    }
    pub struct Listener {
        name: String,
        next: NamedPipeServer,
        client_sid: Option<String>,
    }
    fn create(name: &str, first: bool, client_sid: Option<&str>) -> io::Result<NamedPipeServer> {
        let sd = aih_platform::PrivateSecurity::pipe_client(client_sid)?;
        let mut attr = sd.attributes();
        unsafe {
            ServerOptions::new()
                .first_pipe_instance(first)
                .reject_remote_clients(true)
                .create_with_security_attributes_raw(
                    name,
                    (&mut attr as *mut windows_sys::Win32::Security::SECURITY_ATTRIBUTES).cast(),
                )
        }
    }
    impl Listener {
        pub fn bind(name: &str) -> io::Result<Self> {
            let sid = aih_platform::user_sid()?;
            let client_sid = if let Some(service) = name.strip_prefix(r"\\.\pipe\aiherd-service-") {
                let configured = std::env::var("AIHERD_DESKTOP_SERVICE_PIPE").ok();
                if configured.as_deref() == Some(name)
                    && (sid == "S-1-5-19"
                        || aih_platform::virtual_service_sid(service).ok().as_ref() == Some(&sid))
                {
                    std::env::var("AIHERD_DESKTOP_USER_SID").ok()
                } else {
                    None
                }
            } else {
                None
            };
            Self::bind_for_client(name, client_sid)
        }

        /// Used by a verified SCM worker to admit only its owning gateway in
        /// addition to the worker's own account, Administrators and SYSTEM.
        pub fn bind_for_client(name: &str, client_sid: Option<String>) -> io::Result<Self> {
            pipe_name(name)?;
            Ok(Self {
                name: name.into(),
                next: create(name, true, client_sid.as_deref())?,
                client_sid,
            })
        }
    }

    impl axum::serve::Listener for Listener {
        type Io = NamedPipeServer;
        type Addr = String;
        async fn accept(&mut self) -> (Self::Io, Self::Addr) {
            loop {
                if self.next.connect().await.is_ok() {
                    match create(&self.name, false, self.client_sid.as_deref()) {
                        Ok(next) => {
                            return (std::mem::replace(&mut self.next, next), self.name.clone())
                        }
                        Err(e) => tracing::error!(%e,"create named pipe instance"),
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
            }
        }
        fn local_addr(&self) -> io::Result<Self::Addr> {
            Ok(self.name.clone())
        }
    }
}
