//! Installed graphical sessions and the session selected for local RDP setup.
//! Session IDs are stable within a host: `x11:name` or `wayland:name` on Linux.

use serde::Serialize;

#[derive(Clone, Debug, Serialize)]
pub(crate) struct Desktop {
    pub id: String,
    pub name: String,
    pub session_type: String,
    pub active: bool,
    #[serde(skip_serializing)]
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub desktop_names: Vec<String>,
}

#[cfg(target_os = "linux")]
fn session_file(path: &std::path::Path, session_type: &str, locale: &str) -> Option<Desktop> {
    let id = path.file_stem()?.to_str()?;
    let contents = std::fs::read_to_string(path).ok()?;
    let mut in_entry = false;
    let mut fields = std::collections::HashMap::new();
    for line in contents.lines() {
        let line = line.trim();
        if line.starts_with('[') && line.ends_with(']') {
            in_entry = line == "[Desktop Entry]";
        } else if in_entry && !line.starts_with('#') {
            if let Some((key, value)) = line.split_once('=') {
                fields.insert(key.trim(), value.trim());
            }
        }
    }
    if fields.get("Hidden") == Some(&"true") || fields.get("Type") == Some(&"Link") {
        return None;
    }
    let locale = locale.split(['.', '@']).next().unwrap_or("");
    let language = locale.split('_').next().unwrap_or("");
    let locale_key = format!("Name[{locale}]");
    let language_key = format!("Name[{language}]");
    let name = fields
        .get(locale_key.as_str())
        .or_else(|| fields.get(language_key.as_str()))
        .or_else(|| fields.get("Name"))
        .copied()
        .unwrap_or(id);
    let desktop_names = fields
        .get("DesktopNames")
        .map(|names| {
            names
                .split(';')
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    Some(Desktop {
        id: format!("{session_type}:{id}"),
        name: name.replace("\\s", " "),
        session_type: session_type.to_owned(),
        active: false,
        desktop_names,
    })
}

#[cfg(target_os = "linux")]
fn installed_in(data_dirs: &[std::path::PathBuf], locale: &str) -> Vec<Desktop> {
    let mut desktops = std::collections::BTreeMap::new();
    for data_dir in data_dirs {
        for (folder, session_type) in [("xsessions", "x11"), ("wayland-sessions", "wayland")] {
            let Ok(entries) = std::fs::read_dir(data_dir.join(folder)) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.extension().is_some_and(|ext| ext == "desktop") {
                    if let Some(desktop) = session_file(&path, session_type, locale) {
                        desktops.entry(desktop.id.clone()).or_insert(desktop);
                    }
                }
            }
        }
    }
    desktops.into_values().collect()
}

#[cfg(target_os = "linux")]
fn installed() -> Vec<Desktop> {
    let mut dirs = Vec::new();
    if let Some(home) = std::env::var_os("XDG_DATA_HOME").or_else(|| {
        std::env::var_os("HOME").map(|h| {
            std::path::Path::new(&h)
                .join(".local/share")
                .into_os_string()
        })
    }) {
        dirs.push(std::path::PathBuf::from(home));
    }
    dirs.extend(
        std::env::var("XDG_DATA_DIRS")
            .unwrap_or_else(|_| "/usr/local/share:/usr/share".to_owned())
            .split(':')
            .filter(|s| !s.is_empty())
            .map(std::path::PathBuf::from),
    );
    installed_in(
        &dirs,
        &std::env::var("LC_ALL")
            .or_else(|_| std::env::var("LANG"))
            .unwrap_or_default(),
    )
}

#[cfg(target_os = "linux")]
async fn output(program: &str, args: &[&str]) -> Option<String> {
    let mut command = tokio::process::Command::new(program);
    command.args(args).kill_on_drop(true);
    let output = tokio::time::timeout(std::time::Duration::from_secs(3), command.output())
        .await
        .ok()?
        .ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
}

#[cfg(target_os = "linux")]
fn match_hint(desktop: &Desktop, hint: &str, session_type: Option<&str>) -> bool {
    if session_type.is_some_and(|kind| kind != desktop.session_type) {
        return false;
    }
    let hint = hint.to_ascii_lowercase();
    desktop
        .id
        .split_once(':')
        .is_some_and(|(_, id)| id.eq_ignore_ascii_case(&hint))
        || desktop.name.eq_ignore_ascii_case(&hint)
        || desktop
            .desktop_names
            .iter()
            .any(|name| name.eq_ignore_ascii_case(&hint))
        || (hint == "kde" && desktop.id.to_ascii_lowercase().contains("plasma"))
}

#[cfg(target_os = "linux")]
fn mark_hint(desktops: &mut [Desktop], hint: &str, session_type: Option<&str>) {
    let exact: Vec<_> = desktops
        .iter()
        .enumerate()
        .filter(|(_, desktop)| {
            session_type.is_none_or(|kind| kind == desktop.session_type)
                && desktop
                    .id
                    .split_once(':')
                    .is_some_and(|(_, id)| id.eq_ignore_ascii_case(hint))
        })
        .map(|(index, _)| index)
        .collect();
    if exact.len() == 1 {
        desktops[exact[0]].active = true;
    } else {
        for desktop in desktops.iter_mut() {
            desktop.active |= match_hint(desktop, hint, session_type);
        }
    }
}

#[cfg(target_os = "linux")]
async fn mark_active(desktops: &mut [Desktop]) {
    // logind describes the real sessions, unlike an SSH process's environment.
    let uid = unsafe { libc::geteuid() }.to_string();
    if let Some(sessions) =
        output("loginctl", &["list-sessions", "--no-legend", "--no-pager"]).await
    {
        for line in sessions.lines() {
            let words: Vec<_> = line.split_whitespace().collect();
            if words.len() < 2 || words[1] != uid {
                continue;
            }
            if let Some(properties) = output(
                "loginctl",
                &[
                    "show-session",
                    words[0],
                    "-p",
                    "Desktop",
                    "-p",
                    "Type",
                    "-p",
                    "Active",
                ],
            )
            .await
            {
                let prop = |key: &str| properties.lines().find_map(|line| line.strip_prefix(key));
                if prop("Active=") != Some("yes") {
                    continue;
                }
                let kind = prop("Type=").filter(|s| *s == "x11" || *s == "wayland");
                if let Some(name) = prop("Desktop=").filter(|s| !s.is_empty()) {
                    for name in name.split(':') {
                        mark_hint(desktops, name, kind);
                    }
                }
            }
        }
    }
    if desktops.iter().any(|desktop| desktop.active) {
        return;
    }
    // User services do not always belong to a logind session. This fallback
    // only marks a desktop when the imported environment names it explicitly.
    if let Some(env) = output("systemctl", &["--user", "show-environment"]).await {
        let var = |key: &str| env.lines().find_map(|line| line.strip_prefix(key));
        let names = var("XDG_SESSION_DESKTOP=").or_else(|| var("XDG_CURRENT_DESKTOP="));
        let kind = if var("WAYLAND_DISPLAY=").is_some() {
            Some("wayland")
        } else if var("DISPLAY=").is_some() {
            Some("x11")
        } else {
            None
        };
        if let Some(names) = names {
            let hints: Vec<_> = names.split(':').collect();
            let exact = hints.iter().find(|hint| {
                desktops.iter().any(|desktop| {
                    kind.is_none_or(|kind| desktop.session_type == kind)
                        && desktop
                            .id
                            .split_once(':')
                            .is_some_and(|(_, id)| id.eq_ignore_ascii_case(hint))
                })
            });
            if let Some(hint) = exact.or_else(|| hints.first()) {
                mark_hint(desktops, hint, kind);
            }
        }
    }
}

pub(crate) async fn list() -> Vec<Desktop> {
    #[cfg(target_os = "linux")]
    {
        let mut desktops = installed();
        mark_active(&mut desktops).await;
        desktops
    }
    #[cfg(target_os = "macos")]
    {
        vec![Desktop {
            id: "macos:aqua".into(),
            name: "macOS Desktop (Aqua)".into(),
            session_type: "aqua".into(),
            active: true,
            desktop_names: Vec::new(),
        }]
    }
    #[cfg(windows)]
    {
        vec![Desktop {
            id: "windows:desktop".into(),
            name: "Windows Desktop".into(),
            session_type: "windows".into(),
            active: true,
            desktop_names: Vec::new(),
        }]
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
    {
        Vec::new()
    }
}

/// Choose a local session for setup. Ambiguous hosts require the caller's ID.
pub(crate) fn choose(
    desktops: &[Desktop],
    requested: Option<&str>,
) -> Result<Option<Desktop>, String> {
    if let Some(id) = requested {
        return desktops
            .iter()
            .find(|desktop| desktop.id == id)
            .cloned()
            .map(Some)
            .ok_or_else(|| {
                format!("unknown desktop {id:?}; run `aih rdp <herd> --list-desktops`")
            });
    }
    let active: Vec<_> = desktops.iter().filter(|desktop| desktop.active).collect();
    if active.len() == 1 {
        return Ok(Some(active[0].clone()));
    }
    if active.len() > 1 {
        return Err("multiple active desktops; use --desktop ID from --list-desktops".into());
    }
    if desktops.len() == 1 {
        return Ok(Some(desktops[0].clone()));
    }
    if desktops.len() > 1 {
        return Err("multiple installed desktops; use --desktop ID from --list-desktops".into());
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn platform_listing_has_readable_names() {
        let desktops = list().await;
        assert!(desktops
            .iter()
            .all(|desktop| !desktop.id.is_empty() && !desktop.name.is_empty()));
        #[cfg(any(target_os = "macos", windows))]
        assert_eq!(desktops.len(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn lists_names_and_session_types() {
        let dir = tempfile::tempdir().unwrap();
        for (sub, id, data) in [
            (
                "xsessions",
                "xfce",
                "[Desktop Entry]\nName=Xfce Session\nName[fr]=Bureau Xfce\nDesktopNames=XFCE;\n",
            ),
            (
                "wayland-sessions",
                "plasma",
                "[Desktop Entry]\nName=Plasma (Wayland)\nDesktopNames=KDE;\n",
            ),
        ] {
            let folder = dir.path().join(sub);
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(folder.join(format!("{id}.desktop")), data).unwrap();
        }
        let found = installed_in(&[dir.path().to_path_buf()], "fr_FR.UTF-8");
        assert_eq!(
            found
                .iter()
                .map(|d| (d.id.as_str(), d.name.as_str()))
                .collect::<Vec<_>>(),
            vec![
                ("wayland:plasma", "Plasma (Wayland)"),
                ("x11:xfce", "Bureau Xfce")
            ]
        );
        assert!(match_hint(&found[0], "KDE", Some("wayland")));
        assert!(!match_hint(&found[0], "KDE", Some("x11")));
        let mut found = found;
        mark_hint(&mut found, "plasma", Some("wayland"));
        assert!(found[0].active);
        assert!(!found[1].active);
    }

    #[test]
    fn ambiguous_desktops_need_a_choice() {
        let mut desktops = vec![
            Desktop {
                id: "x11:xfce".into(),
                name: "Xfce".into(),
                session_type: "x11".into(),
                active: false,
                desktop_names: vec![],
            },
            Desktop {
                id: "wayland:plasma".into(),
                name: "KDE Plasma".into(),
                session_type: "wayland".into(),
                active: false,
                desktop_names: vec![],
            },
        ];
        assert!(choose(&desktops, None).is_err());
        assert_eq!(
            choose(&desktops, Some("x11:xfce")).unwrap().unwrap().id,
            "x11:xfce"
        );
        desktops[1].active = true;
        assert_eq!(
            choose(&desktops, None).unwrap().unwrap().id,
            "wayland:plasma"
        );
    }
}
