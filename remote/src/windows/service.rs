//! Native SCM host for installed Windows gateways and their terminal workers.
#[path = "shell_service.rs"]
mod shell_service;
#[path = "store_migration.rs"]
mod store_migration;
#[path = "service_upgrade.rs"]
mod upgrade;

use crate::error::{AppError, Result};
use std::{ffi::OsString, path::PathBuf, sync::OnceLock, time::Duration};
use windows_service::{
    define_windows_service,
    service::*,
    service_control_handler::{self, ServiceControlHandlerResult, ServiceStatusHandle},
    service_dispatcher,
    service_manager::*,
};
#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
enum CaptureAccess {
    Off,
    View,
    Control,
}
impl CaptureAccess {
    fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::View => "view",
            Self::Control => "control",
        }
    }
}

#[derive(clap::Args, Debug)]
pub struct ServiceArgs {
    #[command(subcommand)]
    command: Command,
}
#[derive(clap::Subcommand, Debug)]
enum Command {
    /// Install the Windows service with private state under --root
    Install {
        /// Windows service name
        #[arg(long, default_value = "AIHerd")]
        name: String,
        /// Absolute directory for private service configuration and state
        #[arg(long)]
        root: PathBuf,
        /// Relay WebSocket URL
        #[arg(long)]
        proxy: Option<String>,
        /// Mark this service as a scratch herd for isolated testing
        #[arg(long)]
        scratch: bool,
        /// Windows user allowed to use the installed desktop UI without elevation.
        #[arg(long)]
        desktop_user_sid: Option<String>,
    },
    /// Run the Windows service host (normally started by the service manager)
    Run {
        /// Windows service name
        #[arg(long)]
        name: String,
        /// Absolute directory for private service configuration and state
        #[arg(long)]
        root: PathBuf,
        /// Relay WebSocket URL
        #[arg(long)]
        proxy: Option<String>,
        /// Mark this service as a scratch herd for isolated testing
        #[arg(long)]
        scratch: bool,
        /// Windows user SID allowed to access the desktop UI
        #[arg(long)]
        desktop_user_sid: Option<String>,
        /// Desktop terminal permissions granted by this machine's installer.
        #[arg(long, value_enum)]
        desktop_capture: Option<CaptureAccess>,
    },
    /// Host the isolated shell worker (started by the Service Control Manager).
    #[command(hide = true)]
    RunShells {
        #[arg(long)]
        gateway: String,
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        scratch: bool,
    },
    /// Authorize ordinary desktop terminals for this service and its paired devices.
    DesktopCapture {
        /// Windows service name
        #[arg(long, default_value = "AIHerd")]
        name: String,
        /// Windows account SID whose desktop terminals the installer may share
        #[arg(long)]
        user_sid: String,
        /// Allow viewing, allow viewing and input, or turn desktop access off
        #[arg(
            long,
            value_enum,
            required_unless_present = "disable",
            conflicts_with = "disable"
        )]
        access: Option<CaptureAccess>,
        /// Turn off desktop terminal access for this account
        #[arg(long)]
        disable: bool,
    },
    /// Authorize a desktop account and restart while retaining the SSH guardian.
    DesktopAccess {
        /// Windows service name
        #[arg(long, default_value = "AIHerd")]
        name: String,
        /// Windows user SID to authorize for desktop access
        #[arg(long)]
        user_sid: String,
    },
    /// Start the installed Windows service
    Start {
        /// Windows service name
        #[arg(long, default_value = "AIHerd")]
        name: String,
    },
    /// Stop the Windows service
    Stop {
        /// Windows service name
        #[arg(long, default_value = "AIHerd")]
        name: String,
    },
    /// Gracefully restart the gateway, retaining its SSH guardian.
    Restart {
        /// Windows service name
        #[arg(long, default_value = "AIHerd")]
        name: String,
    },
    /// Install an extracted package and restart, rolling back on failure.
    Upgrade {
        /// Windows service name
        #[arg(long, default_value = "AIHerd")]
        name: String,
        /// Directory containing the extracted replacement package
        #[arg(long)]
        from: PathBuf,
        /// Refuse to upgrade a service not explicitly marked scratch.
        #[arg(long)]
        scratch: bool,
    },
    #[command(hide = true)]
    Preflight {
        /// Windows service name
        #[arg(long)]
        name: String,
    },
    /// Print the installed Windows service state
    Status {
        /// Windows service name
        #[arg(long, default_value = "AIHerd")]
        name: String,
    },
    /// Remove the Windows service registration
    Uninstall {
        /// Windows service name
        #[arg(long, default_value = "AIHerd")]
        name: String,
    },
}
struct Config {
    name: String,
    root: PathBuf,
    proxy: Option<String>,
    scratch: bool,
    desktop_user_sid: Option<String>,
    desktop_capture: Option<CaptureAccess>,
}
impl Config {
    fn arguments(&self) -> Vec<OsString> {
        let mut args = vec![
            "service".into(),
            "run".into(),
            "--name".into(),
            self.name.clone().into(),
            "--root".into(),
            self.root.clone().into_os_string(),
        ];
        if let Some(proxy) = &self.proxy {
            args.extend(["--proxy".into(), proxy.into()]);
        }
        if self.scratch {
            args.push("--scratch".into());
        }
        if let Some(sid) = &self.desktop_user_sid {
            args.extend(["--desktop-user-sid".into(), sid.into()]);
        }
        if let Some(access) = self.desktop_capture {
            args.extend(["--desktop-capture".into(), access.as_str().into()]);
        }
        args
    }
    fn apply_env(&self) {
        for key in ["AIHERD_CAPTURE_SERVICE", "AIHERD_CAPTURE_ACCESS"] {
            std::env::remove_var(key);
        }
        std::env::set_var("AIHERD_ROOT_DIR", &self.root);
        for (key, file) in [
            ("AIHERD_PROXY_CONFIG", "proxy.json"),
            ("AIHERD_HTTP_CONFIG", "http.json"),
            ("AIHERD_SERVE_RESTORE", "serve.json"),
            ("AIH_AUTH_CLIENT_DIR", "auth"),
        ] {
            std::env::set_var(key, self.root.join(file));
        }
        for key in [
            "AIHERD_SWARM",
            "AIHERD_DEBUG",
            "AIHERD_RELAY",
            "AIHERD_PROXY",
        ] {
            std::env::remove_var(key);
        }
        std::env::set_var(
            "AIHERD_HERD_TYPE",
            if self.scratch { "scratch" } else { "real" },
        );
        std::env::set_var("AIHERD_SERVICE_LOG", self.root.join("service.log"));
        std::env::set_var("AIHERD_DESKTOP_SERVICE_PIPE", self.socket());
        if let Some(sid) = &self.desktop_user_sid {
            std::env::set_var("AIHERD_DESKTOP_USER_SID", sid);
        } else {
            std::env::remove_var("AIHERD_DESKTOP_USER_SID");
        }
    }
    fn socket(&self) -> String {
        format!(r"\\.\pipe\aiherd-service-{}", self.name)
    }
}
static CONFIG: OnceLock<Config> = OnceLock::new();
static STATUS: OnceLock<ServiceStatusHandle> = OnceLock::new();
fn err(e: impl std::fmt::Debug) -> AppError {
    AppError::Client(format!("{e:?}"))
}
fn state(state: ServiceState, code: u32) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: if state == ServiceState::Running {
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN
        } else {
            ServiceControlAccept::empty()
        },
        exit_code: ServiceExitCode::Win32(code),
        checkpoint: if state == ServiceState::StartPending || state == ServiceState::StopPending {
            1
        } else {
            0
        },
        wait_hint: Duration::from_secs(15),
        process_id: None,
    }
}
pub fn ready() {
    if let Some(h) = STATUS.get() {
        let _ = h.set_service_status(state(ServiceState::Running, 0));
    }
}
pub fn run(args: ServiceArgs) -> Result<()> {
    match args.command {
        Command::DesktopCapture {
            name,
            user_sid,
            access,
            ..
        } => upgrade::desktop_capture(&name, &user_sid, access.unwrap_or(CaptureAccess::Off)),
        Command::RunShells {
            gateway,
            root,
            scratch,
        } => shell_service::dispatch(gateway, root, scratch),
        Command::Run {
            name,
            root,
            proxy,
            scratch,
            desktop_user_sid,
            desktop_capture,
        } => {
            validate_name(&name)?;
            let dispatcher_name = name.clone();
            CONFIG
                .set(Config {
                    name,
                    root,
                    proxy,
                    scratch,
                    desktop_user_sid,
                    desktop_capture,
                })
                .map_err(|_| err("service already configured"))?;
            service_dispatcher::start(&dispatcher_name, ffi_main).map_err(err)
        }
        Command::Install {
            name,
            root,
            proxy,
            scratch,
            desktop_user_sid,
        } => {
            validate_name(&name)?;
            let desktop_user_sid = desktop_user_sid
                .as_deref()
                .map(aih_platform::desktop_user_sid)
                .transpose()?;
            let executable = std::env::current_exe()?;
            // Hold every executable and path component against replacement
            // through SCM registration, before making any service state.
            let _installation =
                crate::local_transport::service_peer::protect_service_installation(&executable)?;
            if root.exists() {
                return Err(err("service root must be a new directory"));
            }
            aih_platform::private_dir(&root)?;
            // Grant only this explicit service root to LocalService, not the user's store.
            let status = std::process::Command::new("icacls.exe")
                .arg(&root)
                .args(["/grant", "*S-1-5-19:(OI)(CI)F"])
                .status()?;
            if !status.success() {
                return Err(err("could not grant LocalService access to service root"));
            }
            let installer_sid = aih_platform::user_sid()?;
            for args in [
                vec!["/remove:g".to_string(), format!("*{installer_sid}")],
                vec!["/setowner".into(), "*S-1-5-32-544".into()],
            ] {
                if !std::process::Command::new("icacls.exe")
                    .arg(&root)
                    .args(args)
                    .status()?
                    .success()
                {
                    return Err(err("could not assign the service directory ACL"));
                }
            }
            let manager = ServiceManager::local_computer(
                None::<&str>,
                ServiceManagerAccess::CONNECT | ServiceManagerAccess::CREATE_SERVICE,
            )
            .map_err(err)?;
            let arguments = Config {
                name: name.clone(),
                root,
                proxy,
                scratch,
                desktop_user_sid,
                desktop_capture: None,
            }
            .arguments();
            let info = ServiceInfo {
                name: name.into(),
                display_name: "AIHerd remote gateway".into(),
                service_type: ServiceType::OWN_PROCESS,
                start_type: ServiceStartType::AutoStart,
                error_control: ServiceErrorControl::Normal,
                executable_path: executable,
                launch_arguments: arguments,
                dependencies: vec![],
                account_name: Some("NT AUTHORITY\\LocalService".into()),
                account_password: None,
            };
            let service = manager
                .create_service(
                    &info,
                    ServiceAccess::CHANGE_CONFIG | ServiceAccess::START | ServiceAccess::DELETE,
                )
                .map_err(err)?;
            let configured = (|| {
                service.set_description("AIHerd remote access gateway. Runs as LocalService with an isolated credential store.").map_err(err)?;
                service
                    .update_failure_actions(ServiceFailureActions {
                        reset_period: ServiceFailureResetPeriod::After(Duration::from_secs(86400)),
                        reboot_msg: None,
                        command: None,
                        actions: Some(vec![ServiceAction {
                            action_type: ServiceActionType::Restart,
                            delay: Duration::from_secs(5),
                        }]),
                    })
                    .map_err(err)?;
                Ok::<(), AppError>(())
            })();
            if let Err(e) = configured {
                let _ = service.delete();
                return Err(e);
            }
            crate::cli_println!(
                "Service installed; use `aih service start --name {}` to start it",
                info.name.to_string_lossy()
            )?;
            Ok(())
        }
        Command::Uninstall { name } => upgrade::uninstall(&name),
        Command::Restart { name } => upgrade::restart(&name),
        Command::Upgrade {
            name,
            from,
            scratch,
        } => upgrade::install(&name, &from, scratch),
        Command::Preflight { name } => upgrade::preflight(&name),
        Command::DesktopAccess { name, user_sid } => upgrade::desktop_access(&name, &user_sid),
        command => {
            let name = match &command {
                Command::Start { name } | Command::Stop { name } | Command::Status { name } => name,
                _ => unreachable!(),
            };
            let access = ServiceAccess::QUERY_STATUS
                | match &command {
                    Command::Start { .. } => ServiceAccess::START,
                    Command::Stop { .. } => ServiceAccess::STOP,
                    _ => ServiceAccess::empty(),
                };
            let manager =
                ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
                    .map_err(err)?;
            let service = manager.open_service(name, access).map_err(err)?;
            match command {
                Command::Start { .. } => service.start(&[] as &[&str]).map_err(err)?,
                Command::Stop { .. } => {
                    service.stop().map_err(err)?;
                    wait_stopped(&service)?;
                }
                _ => crate::cli_println!("{:?}", service.query_status().map_err(err)?)?,
            }
            Ok(())
        }
    }
}
fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
        Err(err(
            "service name must contain only ASCII letters, digits and hyphens",
        ))
    } else {
        Ok(())
    }
}
fn wait_stopped(service: &Service) -> Result<()> {
    for _ in 0..150 {
        if service.query_status().map_err(err)?.current_state == ServiceState::Stopped {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(err("service did not stop within 15 seconds"))
}
define_windows_service!(ffi_main, service_main);
fn service_main(_: Vec<OsString>) {
    let c = CONFIG.get().unwrap();
    let result =
        (|| -> Result<()> {
            c.apply_env();
            if let Some(access) = c
                .desktop_capture
                .filter(|access| *access != CaptureAccess::Off)
            {
                if c.desktop_user_sid.is_none()
                    || aih_platform::user_sid()? != aih_platform::virtual_service_sid(&c.name)?
                {
                    return Err(err(
                        "desktop capture requires an isolated service and a designated user",
                    ));
                }
                std::env::set_var("AIHERD_CAPTURE_SERVICE", &c.name);
                std::env::set_var("AIHERD_CAPTURE_ACCESS", access.as_str());
            }
            let handle = service_control_handler::register(&c.name, |event| match event {
                ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
                ServiceControl::Stop | ServiceControl::Shutdown => {
                    if let Some(h) = STATUS.get() {
                        let _ = h.set_service_status(state(ServiceState::StopPending, 0));
                    }
                    crate::shutdown::request_stop();
                    ServiceControlHandlerResult::NoError
                }
                _ => ServiceControlHandlerResult::NotImplemented,
            })
            .map_err(err)?;
            STATUS
                .set(handle)
                .map_err(|_| err("service status already set"))?;
            handle
                .set_service_status(state(ServiceState::StartPending, 0))
                .map_err(err)?;
            aih_platform::validate_private_dir(&c.root)?;
            let ctl = crate::http_backend::Ctl::default();
            let tty = crate::sidecar::sibling("aih-tty")?;
            let socket = c.socket();
            crate::web::run_gateway(
                crate::web::GatewayOpts {
                    port: None,
                    socket: c.socket(),
                    proxy: c.proxy.clone(),
                    tailscale: None,
                },
                ctl,
                move || {
                    crate::web::set_supervisor(std::sync::Arc::new(
                        crate::sidecar::Supervisor::spawn(tty, &socket, "", &[]),
                    ));
                },
            )
        })();
    if let Err(e) = &result {
        let _ = std::fs::write(c.root.join("service-error.log"), e.to_string());
    }
    if let Some(h) = STATUS.get() {
        let _ = h.set_service_status(state(
            ServiceState::Stopped,
            if result.is_ok() { 0 } else { 1 },
        ));
    }
}
