//! A legacy account can be restored only while the gateway is headless.
//! Commit its identity change before enabling any desktop grant.
use super::*;
use serde::{Deserialize, Serialize};
use std::io::Write;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Migration {
    name: String,
    root: PathBuf,
    was_running: bool,
    new_worker: bool,
    had_worker_dependency: bool,
    validated: bool,
}

fn journal(installation: &Installed) -> PathBuf {
    installation.directory().join(".aih-service-isolation.json")
}

fn save(path: &Path, record: &Migration) -> Result<()> {
    let temp = path.with_extension(format!("{}.tmp", unique()));
    let result = (|| -> Result<()> {
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temp)?;
        serde_json::to_writer(&mut file, record).map_err(err)?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temp, path)?;
        Ok(())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp);
    }
    result
}

fn service_info(
    installed: &Installed,
    original: &ServiceConfig,
    account: String,
    dependencies: Vec<ServiceDependency>,
) -> ServiceInfo {
    ServiceInfo {
        name: installed.config.name.clone().into(),
        display_name: original.display_name.clone(),
        service_type: original.service_type,
        start_type: original.start_type,
        error_control: original.error_control,
        executable_path: installed.executable.clone(),
        launch_arguments: installed.config.arguments(),
        dependencies,
        account_name: Some(account.into()),
        account_password: None,
    }
}

pub(super) fn recover(installed: &mut Installed) -> Result<()> {
    let path = journal(installed);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let record: Migration = serde_json::from_slice(&bytes).map_err(err)?;
    if record.name != installed.config.name
        || record.root != installed.config.root
        || installed
            .config
            .desktop_capture
            .is_some_and(|mode| mode != CaptureAccess::Off)
    {
        return Err(err(
            "interrupted migration does not match the installed headless service",
        ));
    }
    let original = installed.service.query_config().map_err(err)?;
    let mut dependencies = original.dependencies.clone();
    if !record.had_worker_dependency {
        let dependency = ServiceDependency::Service(format!("{}-Shells", record.name).into());
        dependencies.retain(|dep| dep != &dependency);
    }
    installed.stop()?;
    // The marker is durable before the first ACL update. Transfer is idempotent
    // on a tree containing either side of an interrupted migration.
    if record.validated {
        store_migration::transfer(&record.root, &record.name, true, true)?;
    }
    installed
        .service
        .change_config(&service_info(
            installed,
            &original,
            r"NT AUTHORITY\LocalService".into(),
            dependencies,
        ))
        .map_err(err)?;
    installed.isolated = false;
    if record.new_worker {
        shell_service::remove(
            &record.name,
            &installed.worker_root()?,
            &installed.executable,
            installed.config.scratch,
        )?;
    }
    if record.was_running {
        installed.start()?;
    }
    fs::remove_file(path)?;
    Ok(())
}

/// v6.0.4 retains its SSH process outside the SCM gateway. Close its process
/// tree once, before transferring credentials. A foreground desktop console
/// and another herd have no relationship to this server pipe.
fn close_legacy_shells(installed: &Installed) -> Result<()> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use windows_sys::Win32::{
        Foundation::WAIT_OBJECT_0,
        Storage::FileSystem::SYNCHRONIZE,
        System::{
            Pipes::GetNamedPipeServerProcessId,
            Threading::{OpenProcess, WaitForSingleObject, PROCESS_QUERY_LIMITED_INFORMATION},
        },
    };
    installed.config.apply_env();
    let socket = installed.config.socket();
    let path = crate::ssh_guardian::pipe_for(&socket);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let stream = match rt.block_on(crate::local_transport::connect(&path)) {
        Ok(stream) => stream,
        Err(error) if matches!(error.raw_os_error(), Some(2 | 3)) => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    let mut pid = 0;
    if unsafe { GetNamedPipeServerProcessId(stream.as_raw_handle(), &mut pid) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid) };
    if handle.is_null() {
        return Err(std::io::Error::last_os_error().into());
    }
    let process = unsafe { File::from_raw_handle(handle) };
    crate::local_transport::service_peer::verify_guardian(&installed.config.name, pid)?;
    crate::ssh_guardian::validate_existing_for_service(&socket, &installed.config.root)?;
    // Hold the connected pipe and process across taskkill to pin the server
    // identity. /T also closes non-PTY SSH children from the older release.
    let system = PathBuf::from(
        std::env::var_os("SystemRoot").ok_or_else(|| err("Windows directory unavailable"))?,
    );
    let status = Process::new(system.join(r"System32\taskkill.exe"))
        .args(["/T", "/F", "/PID", &pid.to_string()])
        .stdin(Stdio::null())
        .status()?;
    if !status.success()
        || unsafe { WaitForSingleObject(process.as_raw_handle(), 5000) } != WAIT_OBJECT_0
    {
        return Err(err(
            "the selected gateway's legacy SSH worker did not close",
        ));
    }
    Ok(())
}

pub(super) fn migrate(installed: &mut Installed) -> Result<()> {
    let name = installed.config.name.clone();
    let original = installed.service.query_config().map_err(err)?;
    let was_running =
        installed.service.query_status().map_err(err)?.current_state != ServiceState::Stopped;
    let worker_root = installed.worker_root()?;
    let (_worker, new_worker) = shell_service::register(
        &name,
        &worker_root,
        &installed.executable,
        installed.config.scratch,
    )?;
    let dependency = ServiceDependency::Service(format!("{name}-Shells").into());
    let mut dependencies = original.dependencies.clone();
    let had_worker_dependency = dependencies.contains(&dependency);
    if !had_worker_dependency {
        dependencies.push(dependency);
    }
    let mut record = Migration {
        name: name.clone(),
        root: installed.config.root.clone(),
        was_running,
        new_worker,
        had_worker_dependency,
        validated: false,
    };
    let path = journal(installed);
    save(&path, &record)?;
    let result = (|| -> Result<()> {
        installed.stop()?;
        close_legacy_shells(installed)?;
        store_migration::transfer(&installed.config.root, &name, false, false)?;
        record.validated = true;
        save(&path, &record)?;
        store_migration::transfer(&installed.config.root, &name, false, true)?;
        installed
            .service
            .change_config(&service_info(
                installed,
                &original,
                format!(r"NT SERVICE\{name}"),
                dependencies,
            ))
            .map_err(err)?;
        installed.isolated = true;
        if was_running {
            installed.start()?;
        }
        fs::remove_file(&path)?;
        Ok(())
    })();
    if let Err(failure) = result {
        recover(installed).map_err(|rollback| {
            err(format!(
                "gateway isolation failed: {failure}; recovery failed: {rollback}"
            ))
        })?;
        return Err(failure);
    }
    Ok(())
}
