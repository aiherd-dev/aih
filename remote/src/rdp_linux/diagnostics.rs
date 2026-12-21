//! Recognize GRD's lost desktop handover and restart only the affected user service.
use serde::Serialize;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zbus::{fdo::DBusProxy, zvariant::OwnedObjectPath, Connection, Proxy};

const GRD: &str = "org.gnome.RemoteDesktop";
const HANDOVERS: &str = "/org/gnome/RemoteDesktop/Rdp/Handovers";
const HANDOVER: &str = "org.gnome.RemoteDesktop.Rdp.Handover";
const SESSION_ERROR: &str = "[DaemonHandover] Could not get session id";
const ABANDONED_ERROR: &str = "[DaemonHandover] Failed to start handover: GDBus.Error:org.freedesktop.DBus.Error.UnknownObject: Failed to start handover";

#[derive(Debug, Serialize)]
pub(crate) struct Diagnostic {
    pub code: &'static str,
    pub message: &'static str,
    pub recovery: &'static str,
    #[serde(skip)]
    target: Option<RecoveryTarget>,
}

#[derive(Debug)]
struct RecoveryTarget {
    daemon_pid: u32,
    gateway_owner: String,
    handover_path: String,
}

/// No finding means no recognized fault, not a guarantee of desktop health.
/// Missing buses/journal permissions and slow probes must not block RDP status.
pub(crate) async fn diagnose() -> Vec<Diagnostic> {
    tokio::time::timeout(Duration::from_secs(2), probe())
        .await
        .ok()
        .and_then(Result::ok)
        .flatten()
        .into_iter()
        .collect()
}

async fn probe() -> Result<Option<Diagnostic>, Box<dyn std::error::Error + Send + Sync>> {
    let bus = Connection::system().await?;
    let user_bus = Connection::session().await?;
    probe_on(&bus, &user_bus, "journalctl").await
}

async fn probe_on(
    bus: &Connection,
    user_bus: &Connection,
    journal_program: &str,
) -> Result<Option<Diagnostic>, Box<dyn std::error::Error + Send + Sync>> {
    let dbus = DBusProxy::new(bus).await?;
    // Resolve owners before probing: reads must never activate either daemon.
    let owner = dbus.get_name_owner(GRD.try_into()?).await?;
    let login = Proxy::new(
        bus,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )
    .await?;
    let sessions: Vec<(String, u32, String, String, OwnedObjectPath)> =
        login.call("ListSessions", &()).await?;
    let mut waiting_path = None;
    for (id, uid, _, _, path) in sessions {
        if uid != unsafe { libc::geteuid() } {
            continue;
        }
        let session = Proxy::new(
            bus,
            "org.freedesktop.login1",
            path,
            "org.freedesktop.login1.Session",
        )
        .await?;
        let kind: String = session.get_property("Type").await?;
        let remote: bool = session.get_property("Remote").await?;
        let service: String = session.get_property("Service").await?;
        if !matches!(kind.as_str(), "wayland" | "x11") || !remote || service != "gdm-password" {
            continue;
        }
        let path = format!("{HANDOVERS}/session{id}");
        let handover = Proxy::new(bus, owner.clone(), path.as_str(), HANDOVER).await?;
        if handover
            .get_property::<bool>("HandoverIsWaiting")
            .await
            .unwrap_or(false)
        {
            waiting_path = Some(path);
            break;
        }
    }
    let Some(waiting_path) = waiting_path else {
        return Ok(None);
    };

    let user_dbus = DBusProxy::new(user_bus).await?;
    let user_owner = user_dbus
        .get_name_owner("org.gnome.RemoteDesktop.Handover".try_into()?)
        .await?;
    let pid = user_dbus
        .get_connection_unix_process_id(user_owner.clone().into())
        .await?;
    let manager = Proxy::new(
        bus,
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
    )
    .await?;
    let unit_path: OwnedObjectPath = manager
        .call("GetUnit", &("gnome-remote-desktop.service",))
        .await?;
    let unit = Proxy::new(
        bus,
        "org.freedesktop.systemd1",
        unit_path,
        "org.freedesktop.systemd1.Unit",
    )
    .await?;
    let gateway_started: u64 = unit.get_property("ActiveEnterTimestamp").await?;
    if gateway_started == 0 {
        return Ok(None);
    }
    // Exact messages, current daemon PID, current boot and gateway generation.
    // Repeated MESSAGE matches are ORed by journald. A restart can bind an
    // abandoned client and fail before a later, live login needs this daemon.
    // Do not expose raw journal entries (or fetch credential-bearing messages).
    let journal = super::command(
        journal_program,
        &[
            "--user",
            "--boot",
            "--no-pager",
            "--quiet",
            "--lines=1",
            "--output=json",
            "--output-fields=__REALTIME_TIMESTAMP",
            "--unit=gnome-remote-desktop-handover.service",
            &format!("--since=@{}", gateway_started / 1_000_000),
            &format!("_PID={pid}"),
            &format!("MESSAGE={SESSION_ERROR}"),
            &format!("MESSAGE={ABANDONED_ERROR}"),
        ],
        None,
    )
    .await?;
    let failed_at = journal.lines().find_map(|line| {
        serde_json::from_str::<serde_json::Value>(line).ok()?["__REALTIME_TIMESTAMP"]
            .as_str()?
            .parse::<u64>()
            .ok()
    });
    // Discard a raced service replacement; the next status call probes it anew.
    if user_dbus
        .get_name_owner("org.gnome.RemoteDesktop.Handover".try_into()?)
        .await?
        != user_owner
        || dbus.get_name_owner(GRD.try_into()?).await? != owner
    {
        return Ok(None);
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_micros() as u64;
    // Re-read the matching desktop handover after the journal lookup. A
    // successful reconnect during the probe must clear the warning immediately.
    let handover = Proxy::new(bus, owner.clone(), waiting_path.as_str(), HANDOVER).await?;
    let still_waiting = handover
        .get_property::<bool>("HandoverIsWaiting")
        .await
        .unwrap_or(false);
    let mut diagnostic = classify(still_waiting, gateway_started, failed_at, now);
    if let Some(diagnostic) = &mut diagnostic {
        diagnostic.target = Some(RecoveryTarget {
            daemon_pid: pid,
            gateway_owner: owner.to_string(),
            handover_path: waiting_path,
        });
    }
    Ok(diagnostic)
}

/// The enable/session watchdog calls this; status requests remain read-only.
/// A service replacement or completed handover invalidates the detected fault.
pub(crate) async fn recover(diagnostic: &Diagnostic) -> Result<bool, String> {
    tokio::time::timeout(Duration::from_secs(5), async {
        let bus = Connection::system().await.map_err(|e| e.to_string())?;
        let user_bus = Connection::session().await.map_err(|e| e.to_string())?;
        recover_on(&bus, &user_bus, diagnostic, "systemctl").await
    })
    .await
    .map_err(|_| "GNOME desktop handover recovery timed out".to_owned())?
}

async fn recover_on(
    bus: &Connection,
    user_bus: &Connection,
    diagnostic: &Diagnostic,
    systemctl: &str,
) -> Result<bool, String> {
    let Some(target) = &diagnostic.target else {
        return Ok(false);
    };
    let current = async {
        let dbus = DBusProxy::new(bus).await?;
        if dbus.get_name_owner(GRD.try_into()?).await?.as_str() != target.gateway_owner {
            return Ok::<_, Box<dyn std::error::Error + Send + Sync>>(false);
        }
        let user_dbus = DBusProxy::new(user_bus).await?;
        let pid = user_dbus
            .get_connection_unix_process_id("org.gnome.RemoteDesktop.Handover".try_into()?)
            .await?;
        if pid != target.daemon_pid {
            return Ok(false);
        }
        let handover = Proxy::new(
            bus,
            target.gateway_owner.as_str(),
            target.handover_path.as_str(),
            HANDOVER,
        )
        .await?;
        Ok(handover.get_property::<bool>("HandoverIsWaiting").await?)
    }
    .await;
    // Missing/replaced objects are stale evidence, never authority to restart.
    if !current.unwrap_or(false) {
        return Ok(false);
    }
    super::command(
        systemctl,
        &[
            "--user",
            "try-restart",
            "gnome-remote-desktop-handover.service",
        ],
        None,
    )
    .await?;
    Ok(true)
}

fn classify(
    waiting: bool,
    gateway_started: u64,
    failed_at: Option<u64>,
    now: u64,
) -> Option<Diagnostic> {
    let failed_at = failed_at?;
    // Allow an ordinary handover to settle. Old log messages alone are not a fault.
    if !waiting || failed_at < gateway_started || now.saturating_sub(failed_at) < 5_000_000 {
        return None;
    }
    Some(Diagnostic {
        code: "gnome_handover_session_lost",
        message: "GNOME cannot reconnect to your existing desktop. AIHerd will try to restart its handover service automatically while Remote Desktop is enabled. If Screen disconnects, reopen it.",
        recovery: "systemctl --user restart gnome-remote-desktop-handover.service",
        target: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        atomic::{AtomicBool, AtomicU32, Ordering},
        Arc,
    };

    #[test]
    fn requires_a_pending_handover_and_current_error() {
        let start = 10_000_000;
        let failure = 11_000_000;
        let now = 20_000_000;
        let finding = classify(true, start, Some(failure), now).unwrap();
        assert_eq!(finding.code, "gnome_handover_session_lost");
        assert!(classify(false, start, Some(failure), now).is_none());
        assert!(classify(true, start, None, now).is_none());
        assert!(classify(true, start, Some(start - 1), now).is_none());
        assert!(classify(true, start, Some(now - 1), now).is_none());
        assert!(classify(true, start, Some(now + 1), now).is_none());
    }

    struct Login(Arc<AtomicU32>);
    #[zbus::interface(name = "org.freedesktop.login1.Manager")]
    impl Login {
        fn list_sessions(&self) -> Vec<(String, u32, String, String, OwnedObjectPath)> {
            vec![(
                "42".into(),
                self.0.load(Ordering::SeqCst),
                "fixture".into(),
                String::new(),
                "/org/freedesktop/login1/session/_42".try_into().unwrap(),
            )]
        }
    }
    struct Session;
    #[zbus::interface(name = "org.freedesktop.login1.Session")]
    impl Session {
        #[zbus(property, name = "Type")]
        fn kind(&self) -> &str {
            "wayland"
        }
        #[zbus(property)]
        fn remote(&self) -> bool {
            true
        }
        #[zbus(property)]
        fn service(&self) -> &str {
            "gdm-password"
        }
    }
    struct Handover(Arc<AtomicBool>);
    #[zbus::interface(name = "org.gnome.RemoteDesktop.Rdp.Handover")]
    impl Handover {
        #[zbus(property)]
        fn handover_is_waiting(&self) -> bool {
            self.0.load(Ordering::SeqCst)
        }
    }
    struct Manager;
    #[zbus::interface(name = "org.freedesktop.systemd1.Manager")]
    impl Manager {
        fn get_unit(&self, name: &str) -> OwnedObjectPath {
            assert_eq!(name, "gnome-remote-desktop.service");
            "/org/freedesktop/systemd1/unit/grd".try_into().unwrap()
        }
    }
    struct Unit(u64);
    #[zbus::interface(name = "org.freedesktop.systemd1.Unit")]
    impl Unit {
        #[zbus(property)]
        fn active_enter_timestamp(&self) -> u64 {
            self.0
        }
    }

    /// Own bus and journal executable: never touches the installed herd,
    /// desktop services, or journal. Exercise actual zbus property decoding
    /// and the production journal subprocess/filter path together.
    #[tokio::test]
    async fn isolated_bus_recognizes_fault_and_clears_after_recovery() {
        use std::{os::unix::fs::PermissionsExt, process::Stdio};
        use tokio::io::{AsyncBufReadExt, BufReader};
        let rig = tempfile::tempdir().unwrap();
        let mut daemon = tokio::process::Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--nopidfile", "--print-address=1"])
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let mut reader = BufReader::new(daemon.stdout.take().unwrap()).lines();
        let address = tokio::time::timeout(Duration::from_secs(5), reader.next_line())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        let fixture = zbus::connection::Builder::address(address.as_str())
            .unwrap()
            .build()
            .await
            .unwrap();
        for name in [
            GRD,
            "org.gnome.RemoteDesktop.Handover",
            "org.freedesktop.login1",
            "org.freedesktop.systemd1",
        ] {
            fixture.request_name(name).await.unwrap();
        }
        let uid = Arc::new(AtomicU32::new(unsafe { libc::geteuid() }));
        let waiting = Arc::new(AtomicBool::new(true));
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_micros() as u64;
        let started = now - 20_000_000;
        let server = fixture.object_server();
        server
            .at("/org/freedesktop/login1", Login(uid.clone()))
            .await
            .unwrap();
        server
            .at("/org/freedesktop/login1/session/_42", Session)
            .await
            .unwrap();
        server
            .at(format!("{HANDOVERS}/session42"), Handover(waiting.clone()))
            .await
            .unwrap();
        server
            .at("/org/freedesktop/systemd1", Manager)
            .await
            .unwrap();
        server
            .at("/org/freedesktop/systemd1/unit/grd", Unit(started))
            .await
            .unwrap();
        let client = zbus::connection::Builder::address(address.as_str())
            .unwrap()
            .build()
            .await
            .unwrap();
        let journal = rig.path().join("journalctl");
        // Assert the diagnostic is reading only this process's exact failure
        // since this gateway generation, rather than arbitrary user logs.
        std::fs::write(&journal, format!(
            "#!/bin/sh\nset -eu\n[ \"$#\" -eq 12 ]\n[ \"${{9}}\" = '--since=@{}' ]\n[ \"${{10}}\" = '_PID={}' ]\n[ \"${{11}}\" = 'MESSAGE={SESSION_ERROR}' ]\n[ \"${{12}}\" = 'MESSAGE={ABANDONED_ERROR}' ]\nprintf '%s\\n' '{{\"__REALTIME_TIMESTAMP\":\"{}\"}}'\n",
            started / 1_000_000, std::process::id(), now - 10_000_000,
        )).unwrap();
        std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o700)).unwrap();
        let journal = journal.to_str().unwrap();
        let finding = probe_on(&client, &client, journal).await.unwrap().unwrap();
        assert_eq!(finding.code, "gnome_handover_session_lost");
        let systemctl = rig.path().join("systemctl");
        std::fs::write(&systemctl,
            "#!/bin/sh\nset -eu\n[ \"$*\" = '--user try-restart gnome-remote-desktop-handover.service' ]\nprintf 'restart\\n' >> \"$0.called\"\n"
        ).unwrap();
        std::fs::set_permissions(&systemctl, std::fs::Permissions::from_mode(0o700)).unwrap();
        let systemctl = systemctl.to_str().unwrap();
        assert!(recover_on(&client, &client, &finding, systemctl)
            .await
            .unwrap());
        assert_eq!(
            std::fs::read_to_string(format!("{systemctl}.called")).unwrap(),
            "restart\n"
        );
        // A completed handover clears the finding even with the old error retained.
        waiting.store(false, Ordering::SeqCst);
        assert!(probe_on(&client, &client, journal).await.unwrap().is_none());
        assert!(!recover_on(&client, &client, &finding, systemctl)
            .await
            .unwrap());
        waiting.store(true, Ordering::SeqCst);
        let mut stale = finding;
        stale.target.as_mut().unwrap().daemon_pid += 1;
        assert!(!recover_on(&client, &client, &stale, systemctl)
            .await
            .unwrap());
        stale.target.as_mut().unwrap().daemon_pid -= 1;
        stale.target.as_mut().unwrap().gateway_owner = ":1.999999".into();
        assert!(!recover_on(&client, &client, &stale, systemctl)
            .await
            .unwrap());
        assert_eq!(
            std::fs::read_to_string(format!("{systemctl}.called")).unwrap(),
            "restart\n"
        );
        // A different user's pending desktop is not evidence about this herd.
        waiting.store(true, Ordering::SeqCst);
        uid.store(unsafe { libc::geteuid() } + 1, Ordering::SeqCst);
        assert!(probe_on(&client, &client, journal).await.unwrap().is_none());
        uid.store(unsafe { libc::geteuid() }, Ordering::SeqCst);
        // Missing journal access is an unknown result, never a claimed failure.
        assert!(probe_on(&client, &client, "/nonexistent/journalctl")
            .await
            .is_err());
        daemon.kill().await.unwrap();
        daemon.wait().await.unwrap();
    }
}
