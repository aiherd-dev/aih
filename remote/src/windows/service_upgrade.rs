//! The service owns upgrade and restart transactions, including mapped-image
//! retirement. The installer only supplies a verified, extracted package.
use super::*;
use clap::Parser;
use std::{
    fs::{self, File, OpenOptions},
    os::windows::{ffi::OsStringExt, fs::OpenOptionsExt},
    path::Path,
    process::{Command as Process, Stdio},
    time::{Instant, SystemTime, UNIX_EPOCH},
};

#[path = "service_isolation.rs"]
mod isolation;

const PROGRAMS: [&str; 3] = ["aih.exe", "aih-tty.exe", "aih-rdpauth.exe"];

struct Installed {
    service: Service,
    executable: PathBuf,
    config: Config,
    isolated: bool,
}

impl Installed {
    fn load(name: &str) -> Result<Self> {
        validate_name(name)?;
        if !crate::local_transport::service_peer::elevated_administrator()? {
            return Err(err(
                "service coordination requires an elevated administrator",
            ));
        }
        let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
            .map_err(err)?;
        let service = manager
            .open_service(
                name,
                ServiceAccess::QUERY_CONFIG
                    | ServiceAccess::CHANGE_CONFIG
                    | ServiceAccess::QUERY_STATUS
                    | ServiceAccess::START
                    | ServiceAccess::STOP,
            )
            .map_err(err)?;
        // SCM returns the entire quoted command line in executable_path.
        let selected = service.query_config().map_err(err)?;
        let isolated = selected.account_name.as_ref().is_some_and(|a| {
            a.to_string_lossy()
                .eq_ignore_ascii_case(&format!(r"NT SERVICE\{name}"))
        });
        if !selected.service_type.contains(ServiceType::OWN_PROCESS)
            || !selected
                .account_name
                .as_ref()
                .is_some_and(|a| aih_platform::gateway_service_account(name, a))
        {
            return Err(err(
                "selected SCM account does not belong to this installation",
            ));
        }
        let command = selected.executable_path;
        let args = command_args(command.as_os_str())?;
        if args.get(1).and_then(|a| a.to_str()) != Some("service") {
            return Err(err("service is not an AIHerd gateway"));
        }
        #[derive(Parser)]
        struct Invocation {
            #[command(flatten)]
            args: ServiceArgs,
        }
        let invocation = Invocation::try_parse_from(&args[1..]).map_err(err)?;
        let Command::Run {
            name: configured_name,
            root,
            proxy,
            scratch,
            desktop_user_sid,
            desktop_capture,
        } = invocation.args.command
        else {
            return Err(err("service is not configured with `aih service run`"));
        };
        if configured_name != name || !root.is_absolute() {
            return Err(err(
                "service configuration does not match the requested herd",
            ));
        }
        let executable = PathBuf::from(&args[0]);
        if !executable.is_absolute()
            || executable.file_name().and_then(|n| n.to_str()) != Some("aih.exe")
        {
            return Err(err(
                "service executable must be an absolute path to aih.exe",
            ));
        }
        // Validate the installed program boundary before coordinating a service.
        // Release these handles before an upgrade intentionally retires images.
        drop(crate::local_transport::service_peer::protect_service_installation(&executable)?);
        Ok(Self {
            service,
            executable,
            isolated,
            config: Config {
                name: configured_name,
                root,
                proxy,
                scratch,
                desktop_user_sid,
                desktop_capture,
            },
        })
    }

    fn coordinated(name: &str) -> Result<(Self, File)> {
        let first = Self::load(name)?;
        let lock = first.lock()?;
        let mut installed = Self::load(name)?;
        if first.directory() != installed.directory() {
            return Err(err("the installed program directory changed"));
        }
        isolation::recover(&mut installed)?;
        Ok((installed, lock))
    }

    fn lock(&self) -> Result<File> {
        // Exclusive Windows sharing is released even if this coordinator dies.
        // Keep the lock file so unlink/recreate cannot admit two coordinators.
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .share_mode(0)
            .open(self.directory().join(".aih-upgrade.lock"))
            .map_err(|e| err(format!("another restart/upgrade may be running: {e}")))
    }

    fn directory(&self) -> &Path {
        self.executable.parent().unwrap()
    }

    fn worker_root(&self) -> Result<PathBuf> {
        let mut leaf = self
            .config
            .root
            .file_name()
            .ok_or_else(|| err("invalid service data root"))?
            .to_owned();
        leaf.push("-shells");
        Ok(self.config.root.with_file_name(leaf))
    }

    fn remove_desktop_task(&self) -> Result<()> {
        let windows = std::env::var_os("SystemRoot")
            .ok_or_else(|| err("Windows system directory unavailable"))?;
        let powershell =
            PathBuf::from(windows).join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        let status = Process::new(powershell)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                include_str!("remove_desktop_task.ps1"),
            ])
            .env("AIHERD_TASK_SERVICE", &self.config.name)
            .env("AIHERD_TASK_PROGRAMS", self.directory())
            .stdin(Stdio::null())
            .status()?;
        if !status.success() {
            return Err(err("could not remove the installed desktop task"));
        }
        Ok(())
    }

    fn stop(&self) -> Result<()> {
        if self.service.query_status().map_err(err)?.current_state != ServiceState::Stopped {
            self.service.stop().map_err(err)?;
            wait_stopped(&self.service)?;
        }
        Ok(())
    }

    fn start(&self) -> Result<()> {
        self.service
            .start(&[] as &[&str])
            .map_err(|e| err(format!("Service start failed: {e}")))?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()?;
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            match self.service.query_status().map_err(err)?.current_state {
                ServiceState::Stopped => return Err(err("Service start failed: gateway exited")),
                ServiceState::Running => {
                    let healthy = rt.block_on(async {
                        tokio::time::timeout(
                            Duration::from_millis(500),
                            crate::client::status_request(
                                &crate::client::Target::Unix(self.config.socket()),
                                "GET",
                                "/api/health",
                                "application/json",
                                Vec::new(),
                            ),
                        )
                        .await
                    });
                    if matches!(healthy, Ok(Ok((204, _)))) {
                        // Startup already validates this before SCM Running; check
                        // again so success includes a working guardian endpoint.
                        self.config.apply_env();
                        if self.isolated {
                            return Ok(crate::ssh_guardian::validate_worker(&self.config.name)?);
                        }
                        return crate::ssh_guardian::validate_existing_for_service(
                            &self.config.socket(),
                            &self.config.root,
                        );
                    }
                }
                _ => {}
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        Err(err("Service start failed: gateway readiness timed out"))
    }

    fn check_candidate(&self, binary: &Path) -> Result<()> {
        checked_command(
            binary,
            &["service", "preflight", "--name", &self.config.name],
        )
    }
}

pub(super) fn desktop_access(name: &str, sid: &str) -> Result<()> {
    let sid = aih_platform::desktop_user_sid(sid)?;
    let (mut installed, _lock) = Installed::coordinated(name)?;
    if installed.config.desktop_user_sid.as_deref() == Some(&sid) {
        return Ok(());
    }
    let original = installed.service.query_config().map_err(err)?;
    let info = |arguments| ServiceInfo {
        name: name.into(),
        display_name: original.display_name.clone(),
        service_type: original.service_type,
        start_type: original.start_type,
        error_control: original.error_control,
        executable_path: installed.executable.clone(),
        launch_arguments: arguments,
        dependencies: original.dependencies.clone(),
        account_name: None,
        account_password: None,
    };
    let previous = installed.config.arguments();
    let running =
        installed.service.query_status().map_err(err)?.current_state != ServiceState::Stopped;
    installed.check_candidate(&installed.executable)?;
    installed.config.desktop_user_sid = Some(sid);
    installed.config.desktop_capture = None; // A previous account's grant cannot transfer with its pipe access.
    installed
        .service
        .change_config(&info(installed.config.arguments()))
        .map_err(err)?;
    if running {
        let changed = installed.stop().and_then(|_| installed.start());
        if let Err(error) = changed {
            installed
                .service
                .change_config(&info(previous))
                .map_err(err)?;
            installed.stop()?;
            installed.start()?;
            return Err(error);
        }
    }
    installed.remove_desktop_task()?;
    crate::cli_println!("Desktop access configured for {name}")?;
    Ok(())
}

pub(super) fn preflight(name: &str) -> Result<()> {
    let installed = Installed::load(name)?;
    installed.config.apply_env();
    if installed.isolated {
        return Ok(crate::ssh_guardian::validate_worker(name)?);
    }
    // A stopped service may never have created a guardian. A live service
    // must have one; refuse incompatible reuse before stopping that service.
    let running =
        installed.service.query_status().map_err(err)?.current_state != ServiceState::Stopped;
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let present = rt.block_on(async {
        matches!(
            tokio::time::timeout(
                Duration::from_millis(500),
                crate::client::status_request(
                    &crate::client::Target::Unix(crate::ssh_guardian::pipe_for(
                        &installed.config.socket()
                    )),
                    "GET",
                    "/api/health",
                    "application/json",
                    Vec::new(),
                )
            )
            .await,
            Ok(Ok((204, _)))
        )
    });
    if running || present {
        crate::ssh_guardian::validate_existing_for_service(
            &installed.config.socket(),
            &installed.config.root,
        )?;
    }
    Ok(())
}

pub(super) fn desktop_capture(name: &str, user_sid: &str, access: CaptureAccess) -> Result<()> {
    let (mut installed, _lock) = Installed::coordinated(name)?;
    let sid = aih_platform::desktop_user_sid(user_sid)?;
    if !sid.starts_with("S-1-5-21-") && !sid.starts_with("S-1-12-1-") {
        return Err(err("desktop capture requires a personal Windows account"));
    }
    if installed.config.desktop_capture == Some(access)
        && installed.config.desktop_user_sid.as_deref() == Some(&sid)
    {
        return Ok(());
    }
    if access != CaptureAccess::Off && !installed.isolated {
        isolation::migrate(&mut installed)?;
    }
    let original = installed.service.query_config().map_err(err)?;
    let previous = installed.config.arguments();
    let was_running =
        installed.service.query_status().map_err(err)?.current_state != ServiceState::Stopped;
    let executable = installed.executable.clone();
    let change = |arguments| ServiceInfo {
        name: name.into(),
        display_name: original.display_name.clone(),
        service_type: original.service_type,
        start_type: original.start_type,
        error_control: original.error_control,
        executable_path: executable.clone(),
        launch_arguments: arguments,
        dependencies: original.dependencies.clone(),
        account_name: None,
        account_password: None,
    };
    installed.config.desktop_capture = Some(access);
    installed.config.desktop_user_sid = Some(sid);
    if was_running {
        installed.stop()?;
    }
    let result = (|| -> Result<()> {
        installed
            .service
            .change_config(&change(installed.config.arguments()))
            .map_err(err)?;
        if was_running {
            installed.start()?;
        }
        Ok(())
    })();
    if let Err(failure) = result {
        installed.stop()?;
        installed
            .service
            .change_config(&change(previous))
            .map_err(err)?;
        if was_running {
            installed.start()?;
        }
        return Err(failure);
    }
    crate::cli_println!("Desktop terminal access for {name}: {}", access.as_str())?;
    Ok(())
}

pub(super) fn uninstall(name: &str) -> Result<()> {
    let (installed, _lock) = Installed::coordinated(name)?;
    if installed.service.query_status().map_err(err)?.current_state != ServiceState::Stopped {
        return Err(err("stop the service before uninstalling"));
    }
    installed.remove_desktop_task()?;
    if installed.isolated {
        shell_service::remove(
            name,
            &installed.worker_root()?,
            &installed.executable,
            installed.config.scratch,
        )?;
    }
    let manager =
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT).map_err(err)?;
    manager
        .open_service(name, ServiceAccess::DELETE)
        .map_err(err)?
        .delete()
        .map_err(err)?;
    Ok(())
}

pub(super) fn restart(name: &str) -> Result<()> {
    let (installed, _lock) = Installed::coordinated(name)?;
    installed.check_candidate(&installed.executable)?;
    installed.stop()?;
    installed.start()?;
    crate::cli_println!("Service restarted; SSH guardian retained")?;
    Ok(())
}

pub(super) fn install(name: &str, from: &Path, scratch: bool) -> Result<()> {
    let (installed, _lock) = Installed::coordinated(name)?;
    if scratch && !installed.config.scratch {
        return Err(err("Refusing a scratch upgrade against a real service"));
    }
    let transaction = installed
        .directory()
        .join(format!(".aih-upgrade-{}", unique()));
    fs::create_dir(&transaction)?;
    let mut retain_backups = false;
    let outcome = install_inner(&installed, from, &transaction, &mut retain_backups);
    // Keep backups if rollback itself failed, with the recovery path in the error.
    if !retain_backups {
        let _ = fs::remove_dir_all(&transaction);
    }
    clear_retired(installed.directory());
    outcome
}

fn install_inner(
    installed: &Installed,
    from: &Path,
    transaction: &Path,
    retain_backups: &mut bool,
) -> Result<()> {
    let next = transaction.join("next");
    let previous = transaction.join("previous");
    fs::create_dir(&next)?;
    fs::create_dir(&previous)?;
    // Stage all files and backups before disrupting the service. The candidate
    // preflight executes the successor's guardian protocol/identity validation.
    for program in PROGRAMS {
        fs::copy(from.join(program), next.join(program))?;
        checked_command(&next.join(program), &["--version"])?;
        let current = installed.directory().join(program);
        if current.exists() {
            fs::copy(&current, previous.join(program))?;
        }
    }
    installed.check_candidate(&next.join("aih.exe"))?;
    let was_running =
        installed.service.query_status().map_err(err)?.current_state != ServiceState::Stopped;
    installed.stop()?;
    *retain_backups = true;
    let change = (|| {
        for program in PROGRAMS {
            let current = installed.directory().join(program);
            retire(&current)?;
            fs::copy(next.join(program), current)?;
        }
        installed.start()
    })();
    if let Err(failure) = change {
        let rollback = (|| {
            installed.stop()?;
            for program in PROGRAMS {
                let current = installed.directory().join(program);
                retire(&current)?;
                let old = previous.join(program);
                if old.exists() {
                    fs::copy(old, current)?;
                }
            }
            if was_running {
                installed.start()?;
            }
            Ok::<(), AppError>(())
        })();
        if let Err(rollback_error) = rollback {
            return Err(err(format!(
                "{failure}; rollback failed: {rollback_error}; backups: {}",
                previous.display()
            )));
        }
        *retain_backups = false;
        return Err(err(format!("{failure}; previous installation restored")));
    }
    *retain_backups = false;
    crate::cli_println!("Service upgraded and ready; SSH guardian retained")?;
    Ok(())
}

fn unique() -> String {
    format!(
        "{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    )
}

fn retire(path: &Path) -> Result<()> {
    if path.exists() {
        let stem = path.file_stem().unwrap().to_string_lossy();
        fs::rename(
            path,
            path.with_file_name(format!("{stem}-retired-{}.exe", unique())),
        )?;
    }
    Ok(())
}

fn clear_retired(directory: &Path) {
    if let Ok(files) = fs::read_dir(directory) {
        for file in files.flatten() {
            let name = file.file_name();
            let name = name.to_string_lossy();
            if PROGRAMS
                .iter()
                .any(|p| name.starts_with(&format!("{}-retired-", p.trim_end_matches(".exe"))))
                && name.ends_with(".exe")
            {
                // Windows refuses deletion while an old guardian/client maps it.
                let _ = fs::remove_file(file.path());
            }
        }
    }
}

fn checked_command(binary: &Path, args: &[&str]) -> Result<()> {
    let mut child = Process::new(binary)
        .args(args)
        .stdin(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        if let Some(status) = child.try_wait()? {
            return if status.success() {
                Ok(())
            } else {
                Err(err(format!(
                    "Candidate check failed: {} {} ({status})",
                    binary.display(),
                    args.join(" ")
                )))
            };
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(err("Candidate check timed out"));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub(super) fn command_args(command: &std::ffi::OsStr) -> Result<Vec<OsString>> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::{Foundation::LocalFree, UI::Shell::CommandLineToArgvW};
    let wide: Vec<u16> = command.encode_wide().chain(Some(0)).collect();
    let mut count = 0;
    let argv = unsafe { CommandLineToArgvW(wide.as_ptr(), &mut count) };
    if argv.is_null() {
        return Err(std::io::Error::last_os_error().into());
    }
    let args = unsafe { std::slice::from_raw_parts(argv, count as usize) }
        .iter()
        .map(|&arg| {
            let mut len = 0;
            while unsafe { *arg.add(len) } != 0 {
                len += 1;
            }
            OsString::from_wide(unsafe { std::slice::from_raw_parts(arg, len) })
        })
        .collect();
    unsafe {
        LocalFree(argv.cast());
    }
    Ok(args)
}
