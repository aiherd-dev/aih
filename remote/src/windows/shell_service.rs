//! SCM owns this process independently of the gateway. SSH, SFTP and ConPTY
//! children inherit this service's account and its separate working directory.
use super::*;
use std::path::Path;

struct ShellConfig {
    gateway: String,
    name: String,
    root: PathBuf,
    scratch: bool,
}
static SHELLS: OnceLock<ShellConfig> = OnceLock::new();

pub(super) fn dispatch(gateway: String, root: PathBuf, scratch: bool) -> Result<()> {
    validate_name(&gateway)?;
    if !root.is_absolute() {
        return Err(err(
            "shell worker requires an absolute private state directory",
        ));
    }
    let name = format!("{gateway}-Shells");
    SHELLS
        .set(ShellConfig {
            gateway,
            name: name.clone(),
            root,
            scratch,
        })
        .map_err(|_| err("shell service already configured"))?;
    service_dispatcher::start(name, ffi_shells).map_err(err)
}

fn arguments(gateway: &str, root: &Path, scratch: bool) -> Vec<OsString> {
    [
        "service".into(),
        "run-shells".into(),
        "--gateway".into(),
        gateway.into(),
        "--root".into(),
        root.as_os_str().into(),
    ]
    .into_iter()
    .chain(scratch.then(|| OsString::from("--scratch")))
    .collect()
}

fn validate(
    service: &Service,
    gateway: &str,
    root: &Path,
    executable: &Path,
    scratch: bool,
) -> Result<()> {
    let config = service.query_config().map_err(err)?;
    let command = super::upgrade::command_args(config.executable_path.as_os_str())?;
    let expected = format!(r"NT SERVICE\{gateway}-Shells");
    if !config
        .account_name
        .as_ref()
        .is_some_and(|name| name.to_string_lossy().eq_ignore_ascii_case(&expected))
        || command.first().map(Path::new) != Some(executable)
        || command[1..] != arguments(gateway, root, scratch)
    {
        return Err(err("shell worker service belongs to another installation"));
    }
    Ok(())
}

pub(super) fn remove(gateway: &str, root: &Path, executable: &Path, scratch: bool) -> Result<()> {
    let manager =
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).map_err(err)?;
    let name = format!("{gateway}-Shells");
    let worker = match manager.open_service(
        name,
        ServiceAccess::QUERY_CONFIG
            | ServiceAccess::QUERY_STATUS
            | ServiceAccess::STOP
            | ServiceAccess::DELETE,
    ) {
        Ok(service) => service,
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => return Ok(()),
        Err(e) => return Err(err(e)),
    };
    validate(&worker, gateway, root, executable, scratch)?;
    if worker.query_status().map_err(err)?.current_state != ServiceState::Stopped {
        worker.stop().map_err(err)?;
        wait_stopped(&worker)?;
    }
    worker.delete().map_err(err)?;
    // Nonempty worker data has the same retention as the gateway data root.
    let _ = std::fs::remove_dir(root);
    Ok(())
}

pub(super) fn register(
    gateway: &str,
    root: &Path,
    executable: &Path,
    scratch: bool,
) -> Result<(Service, bool)> {
    let name = format!("{gateway}-Shells");
    let args = arguments(gateway, root, scratch);
    let _ancestors = crate::local_transport::service_peer::protect_store_parent(root)?;
    let manager = ServiceManager::local_computer(
        None::<&str>,
        ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
    )
    .map_err(err)?;
    let access = ServiceAccess::QUERY_CONFIG
        | ServiceAccess::CHANGE_CONFIG
        | ServiceAccess::START
        | ServiceAccess::STOP
        | ServiceAccess::DELETE
        | ServiceAccess::QUERY_STATUS;
    let account = format!(r"NT SERVICE\{name}");
    match manager.open_service(&name, access) {
        Ok(service) => {
            validate(&service, gateway, root, executable, scratch)?;
            aih_platform::PrivateSecurity::validate_service_directory(root, &name)?;
            Ok((service, false))
        }
        Err(windows_service::Error::Winapi(e)) if e.raw_os_error() == Some(1060) => {
            let existing_root = root.try_exists()?;
            if existing_root {
                aih_platform::PrivateSecurity::validate_service_directory(root, &name)?;
            }
            let service = manager
                .create_service(
                    &ServiceInfo {
                        name: name.clone().into(),
                        display_name: format!("{gateway} terminal shells").into(),
                        service_type: ServiceType::OWN_PROCESS,
                        start_type: ServiceStartType::OnDemand,
                        error_control: ServiceErrorControl::Normal,
                        executable_path: executable.into(),
                        launch_arguments: args,
                        dependencies: Vec::new(),
                        account_name: Some(account.into()),
                        account_password: None,
                    },
                    access,
                )
                .map_err(err)?;
            let configure = || -> Result<()> {
                use windows_sys::Win32::System::Services::{
                    ChangeServiceConfig2W, SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO,
                    SERVICE_REQUIRED_PRIVILEGES_INFOW,
                };
                let privileges: Vec<u16> = "SeChangeNotifyPrivilege\0\0".encode_utf16().collect();
                let required = SERVICE_REQUIRED_PRIVILEGES_INFOW {
                    pmszRequiredPrivileges: privileges.as_ptr().cast_mut(),
                };
                if unsafe {
                    ChangeServiceConfig2W(
                        service.raw_handle().cast(),
                        SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO,
                        (&required as *const SERVICE_REQUIRED_PRIVILEGES_INFOW).cast(),
                    )
                } == 0
                {
                    return Err(std::io::Error::last_os_error().into());
                }
                if !existing_root {
                    aih_platform::PrivateSecurity::create_service_directory(root, &name)?;
                }
                Ok(())
            };
            if let Err(e) = configure() {
                let _ = service.delete();
                return Err(e);
            }
            Ok((service, true))
        }
        Err(e) => Err(err(e)),
    }
}

fn set_paths(root: &Path, scratch: bool) {
    std::env::set_var("AIHERD_HERD_TYPE", if scratch { "scratch" } else { "real" });
    std::env::set_var("AIHERD_ROOT_DIR", root);
    for (key, leaf) in [
        ("AIHERD_PROXY_CONFIG", "proxy.json"),
        ("AIHERD_HTTP_CONFIG", "http.json"),
        ("AIHERD_SERVE_RESTORE", "serve.json"),
        ("AIH_AUTH_CLIENT_DIR", "auth"),
    ] {
        std::env::set_var(key, root.join(leaf));
    }
    for key in [
        "AIHERD_DESKTOP_USER_SID",
        "AIHERD_DESKTOP_SERVICE_PIPE",
        "AIHERD_RELAY",
        "AIHERD_PROXY",
        "AIHERD_SWARM",
        "AIHERD_DEBUG",
    ] {
        std::env::remove_var(key);
    }
}

define_windows_service!(ffi_shells, shell_main);
fn shell_main(_: Vec<OsString>) {
    let config = SHELLS.get().unwrap();
    let Ok(status) = service_control_handler::register(&config.name, |event| match event {
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        ServiceControl::Stop | ServiceControl::Shutdown => {
            crate::shutdown::request_stop();
            ServiceControlHandlerResult::NoError
        }
        _ => ServiceControlHandlerResult::NotImplemented,
    }) else {
        return;
    };
    let run = || -> Result<()> {
        status
            .set_service_status(state(ServiceState::StartPending, 0))
            .map_err(err)?;
        if aih_platform::user_sid()? != aih_platform::virtual_service_sid(&config.name)? {
            return Err(err("shell worker requires its own SCM virtual account"));
        }
        crate::ssh_guardian::mark_isolated_worker();
        set_paths(&config.root, config.scratch);
        aih_platform::validate_private_dir(&config.root)?;
        std::env::set_current_dir(&config.root)?;
        let gateway = aih_platform::virtual_service_sid(&config.gateway)?;
        let socket = format!(r"\\.\pipe\aiherd-worker-{}", config.gateway);
        tokio::runtime::Runtime::new()?.block_on(async {
            let listener =
                crate::local_transport::Listener::bind_for_client(&socket, Some(gateway))?;
            let router = crate::web::ssh_guardian_router();
            let mut stop = crate::shutdown::Signal::terminate()?;
            status
                .set_service_status(state(ServiceState::Running, 0))
                .map_err(err)?;
            axum::serve(listener, router)
                .with_graceful_shutdown(async move { stop.recv().await })
                .await?;
            Ok(())
        })
    };
    let result = run();
    let _ = status.set_service_status(state(ServiceState::Stopped, u32::from(result.is_err())));
}
