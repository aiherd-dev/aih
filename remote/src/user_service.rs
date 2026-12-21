//! Install a per-user unit without root access or copying the running binary.
use crate::error::{AppError, Result};
use std::{
    fs,
    io::Write,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::Command,
};
const UNIT: &str = "aih.service";
const MARKER: &str = "# Installed by aih install-systemd\n";
const TEMPLATE: &str = include_str!("../../packaging/linux/aih.service");
fn error(message: impl Into<String>) -> AppError {
    AppError::Client(message.into())
}

fn config_root() -> Result<PathBuf> {
    Ok(std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .unwrap_or(aih_platform::home()?.join(".config")))
}
fn render(executable: &Path) -> Result<String> {
    let path = executable
        .to_str()
        .ok_or_else(|| error("systemd installation requires a UTF-8 executable path"))?;
    if !executable.is_absolute() || path.chars().any(char::is_control) {
        return Err(error(
            "systemd installation requires an absolute executable path without control characters",
        ));
    }
    // systemd command parsing is not shell parsing: quote whitespace, escape
    // string syntax and specifiers, and use ':' to disable dollar expansion.
    // systemd rejects quotes/backslashes in the executable token itself; env
    // execs the exact path as an argument, without introducing a shell.
    let quoted = path
        .replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('%', "%%");
    Ok(format!(
        "{MARKER}{}",
        TEMPLATE.replace(
            "ExecStart=%h/.local/bin/aih serve",
            &format!("ExecStart=:/usr/bin/env -- \"{quoted}\" serve")
        )
    ))
}

fn write_unit(path: &Path, content: &str, force: bool) -> Result<()> {
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err(error(format!("{} is not a regular unit file; remove the link or choose a normal user unit directory", path.display())));
        }
        let existing = fs::read_to_string(path)?;
        if existing != content && !existing.starts_with(MARKER) && !force {
            return Err(error(format!(
                "{} already contains a custom unit; use --force to replace it",
                path.display()
            )));
        }
        if existing == content {
            return Ok(());
        }
    }
    let temp = path.with_file_name(format!(".aih-service-{}.tmp", std::process::id()));
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp)?;
    let result = (|| -> std::io::Result<()> {
        file.write_all(content.as_bytes())?;
        file.sync_all()?;
        fs::rename(&temp, path)?;
        fs::File::open(path.parent().unwrap())?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result.map_err(Into::into)
}
fn systemctl(args: &[&str]) -> Result<()> {
    let output = Command::new("systemctl")
        .arg("--user")
        .args(args)
        .output()
        .map_err(|e| error(format!("cannot run systemctl --user: {e}")))?;
    if !output.status.success() {
        return Err(error(format!(
            "systemctl --user {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}
pub fn install(now: bool, force: bool) -> Result<()> {
    let executable = std::env::current_exe()?;
    let content = render(&executable)?;
    // Check the manager before writing a persistent unit. A transient service
    // has higher load-path precedence; never silently replace a running herd.
    let output = Command::new("systemctl")
        .args(["--user", "show", UNIT, "--property=Transient", "--value"])
        .output()
        .map_err(|e| error(format!("cannot reach systemd user manager: {e}")))?;
    if !output.status.success() {
        return Err(error(format!(
            "cannot query systemd user manager: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    if String::from_utf8_lossy(&output.stdout).trim() == "yes" {
        return Err(error("aih.service is currently transient. Stop it with `systemctl --user stop aih.service`, then rerun install-systemd. Keep any owned terminals before stopping it."));
    }
    let directory = config_root()?.join("systemd/user");
    fs::create_dir_all(&directory)?;
    let _lock = aih_platform::Lock::acquire(&directory.join(".aih-install.lock"))?;
    let path = directory.join(UNIT);
    write_unit(&path, &content, force)?;
    systemctl(&["daemon-reload"])
        .map_err(|e| error(format!("Unit installed at {}, but {e}", path.display())))?;
    let args = if now {
        vec!["enable", "--now", UNIT]
    } else {
        vec!["enable", UNIT]
    };
    systemctl(&args)
        .map_err(|e| error(format!("Unit installed at {}, but {e}", path.display())))?;
    crate::cli_println!("Installed {}", path.display())?;
    crate::cli_println!(
        "Enabled aih.service for user login{}.",
        if now { " and requested startup" } else { "" }
    )?;
    crate::cli_println!(
        "Executable: {} (keep aih-fdkeeper beside it)",
        executable.display()
    )?;
    if !now {
        crate::cli_println!("Start now: systemctl --user start aih.service")?;
    }
    crate::cli_println!("Status: systemctl --user status aih.service")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn executable_paths_are_literal_and_cannot_add_unit_directives() {
        let unit = render(Path::new("/tmp/space $HOME %n \\\"/aih")).unwrap();
        assert!(
            unit.contains("ExecStart=:/usr/bin/env -- \"/tmp/space $HOME %%n \\\\\\\"/aih\" serve")
        );
        assert!(render(Path::new("/tmp/aih\nUser=root")).is_err());
        assert!(render(Path::new("relative/aih")).is_err());
    }
    #[test]
    fn custom_units_survive_until_explicitly_replaced_and_links_are_not_followed() {
        let dir = std::env::temp_dir().join(format!("aih-service-test-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(UNIT);
        fs::write(&path, "custom unit\n").unwrap();
        let generated = render(Path::new("/opt/aih/aih")).unwrap();
        assert!(write_unit(&path, &generated, false).is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "custom unit\n");
        write_unit(&path, &generated, true).unwrap();
        write_unit(&path, &generated, false).unwrap();
        let update = render(Path::new("/opt/new/aih")).unwrap();
        write_unit(&path, &update, false).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), update);
        fs::remove_file(&path).unwrap();
        let other = dir.join("other");
        fs::write(&other, "keep").unwrap();
        std::os::unix::fs::symlink(&other, &path).unwrap();
        assert!(write_unit(&path, &generated, true).is_err());
        assert_eq!(fs::read_to_string(&other).unwrap(), "keep");
        fs::remove_dir_all(dir).unwrap();
    }
}
