//! Keep the Mac awake while the herd is served to the outside world.
//!
//! The assertion is held by the server, never by the app: an app-held one dies
//! when the app quits, and the case this exists for is a closed lid with a
//! phone attached through the relay. `-w <our pid>` releases it if we crash.

#[cfg(target_os = "macos")]
use std::process::{Child, Command};
#[cfg(target_os = "macos")]
type Inhibitor = Child;
#[cfg(target_os = "linux")]
type Inhibitor = std::os::fd::OwnedFd;
use std::sync::{LazyLock, Mutex};
use tokio::sync::watch;

/// "off" — not serving; "on" — assertion held; "overridden" — user said no.
/// Latched, so a client connecting mid-serve gets the state at once.
static STATE: LazyLock<watch::Sender<&'static str>> = LazyLock::new(|| watch::channel("off").0);

pub fn state_rx() -> watch::Receiver<&'static str> {
    STATE.subscribe()
}

struct St {
    /// OR'd sources: the http listeners and the relay report
    /// separately, so one stopping can't drop the assertion another needs.
    listeners: bool,
    relay: bool,
    suppressed: bool,
    caf: Option<Inhibitor>,
}

impl St {
    fn serving(&self) -> bool {
        self.listeners || self.relay
    }
}

static ST: Mutex<St> = Mutex::new(St {
    listeners: false,
    relay: false,
    suppressed: false,
    caf: None,
});

fn reconcile(st: &mut St) {
    let want = st.serving() && !st.suppressed;
    match (&mut st.caf, want) {
        (None, true) => match acquire() {
            Ok(inhibitor) => st.caf = Some(inhibitor),
            Err(e) => tracing::warn!(%e, "sleep inhibition unavailable"),
        },
        (Some(_), false) => {
            #[cfg(target_os = "macos")]
            if let Some(mut child) = st.caf.take() {
                let _ = child.kill();
                let _ = child.wait();
            }
            #[cfg(target_os = "linux")]
            {
                st.caf.take();
            } // closing the owned FD releases logind's lock
        }
        _ => {}
    }
    STATE.send_replace(if !st.serving() {
        "off"
    } else if st.caf.is_some() {
        "on"
    } else if st.suppressed {
        "overridden"
    } else {
        "unavailable"
    });
}

/// Any serve mode on holds the assertion; all of them off releases it and
/// clears the override, so the next serve session starts preventing again.
pub fn set_serving(on: bool) {
    let mut st = ST.lock().unwrap();
    st.listeners = on;
    apply(&mut st);
}

pub fn set_relay_serving(on: bool) {
    let mut st = ST.lock().unwrap();
    st.relay = on;
    apply(&mut st);
}

fn apply(st: &mut St) {
    if !st.serving() {
        st.suppressed = false;
    }
    reconcile(st);
}

/// The user's explicit "stop preventing sleep", and its undo.
pub fn set_suppressed(on: bool) {
    let mut st = ST.lock().unwrap();
    st.suppressed = on;
    reconcile(&mut st);
}

#[cfg(target_os = "macos")]
mod macos {
    use core_foundation_sys::array::{CFArrayGetCount, CFArrayGetValueAtIndex, CFArrayRef};
    use core_foundation_sys::base::{kCFAllocatorDefault, CFRelease};
    use core_foundation_sys::dictionary::{
        CFDictionaryGetCount, CFDictionaryGetKeysAndValues, CFDictionaryGetValue, CFDictionaryRef,
    };
    use core_foundation_sys::number::{kCFNumberSInt32Type, CFNumberGetValue, CFNumberRef};
    use core_foundation_sys::string::{
        kCFStringEncodingUTF8, CFStringCreateWithCString, CFStringGetCString, CFStringRef,
    };

    #[link(name = "IOKit", kind = "framework")]
    extern "C" {
        /// pid (CFNumber) → CFArray of one CFDictionary per assertion.
        fn IOPMCopyAssertionsByProcess(out: *mut CFDictionaryRef) -> i32;
    }

    /// The power assertions `pid` holds — `pmset -g assertions` without the shell.
    /// By-process rather than the shorter system-wide `IOPMCopyAssertionsStatus`,
    /// which any other app holding one (Amphetamine, Chrome playing video) makes
    /// useless for proving *ours* went away.
    pub fn assertion_types(pid: i32) -> Vec<String> {
        let mut out = Vec::new();
        unsafe {
            let mut dict: CFDictionaryRef = std::ptr::null();
            if IOPMCopyAssertionsByProcess(&mut dict) != 0 || dict.is_null() {
                return out;
            }
            let n = CFDictionaryGetCount(dict) as usize;
            let mut keys = vec![std::ptr::null(); n];
            let mut vals = vec![std::ptr::null(); n];
            CFDictionaryGetKeysAndValues(dict, keys.as_mut_ptr(), vals.as_mut_ptr());
            // kIOPMAssertionTypeKey
            let type_key = CFStringCreateWithCString(
                kCFAllocatorDefault,
                b"AssertType\0".as_ptr() as *const _,
                kCFStringEncodingUTF8,
            );
            for i in 0..n {
                let mut kpid: i32 = 0;
                CFNumberGetValue(
                    keys[i] as CFNumberRef,
                    kCFNumberSInt32Type,
                    &mut kpid as *mut i32 as *mut _,
                );
                if kpid != pid {
                    continue;
                }
                let arr = vals[i] as CFArrayRef;
                for j in 0..CFArrayGetCount(arr) {
                    let a = CFArrayGetValueAtIndex(arr, j) as CFDictionaryRef;
                    let ty = CFDictionaryGetValue(a, type_key as *const _) as CFStringRef;
                    if ty.is_null() {
                        continue;
                    }
                    let mut buf = [0i8; 64];
                    if CFStringGetCString(ty, buf.as_mut_ptr(), 64, kCFStringEncodingUTF8) != 0 {
                        out.push(
                            std::ffi::CStr::from_ptr(buf.as_ptr())
                                .to_string_lossy()
                                .into_owned(),
                        );
                    }
                }
            }
            CFRelease(type_key as *const _);
            CFRelease(dict as *const _);
        }
        out
    }
}
#[cfg(target_os = "macos")]
pub use macos::assertion_types;

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    /// Drives a local `St` rather than the global one: `Ctl::apply`'s own tests
    /// call `set_serving`, and in a shared test process that would race this.
    #[test]
    fn assertion_follows_serving_and_override() {
        let mut st = St {
            listeners: true,
            relay: false,
            suppressed: false,
            caf: None,
        };
        reconcile(&mut st);
        let pid = st.caf.as_ref().expect("caffeinate spawned").id() as i32;
        std::thread::sleep(std::time::Duration::from_millis(500));
        let held = assertion_types(pid);
        // -i registers on battery too; -s may be created-but-ignored off AC.
        assert!(
            held.iter().any(|t| t == "PreventUserIdleSystemSleep"),
            "held: {held:?}"
        );

        st.suppressed = true; // the user clicks "stop preventing sleep"
        reconcile(&mut st);
        assert!(st.caf.is_none());
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(assertion_types(pid).is_empty());

        reconcile(&mut st); // still serving, still suppressed
        assert!(st.caf.is_none());

        // A second source keeps the override: not everything went off.
        st.relay = true;
        apply(&mut st);
        assert!(st.caf.is_none(), "override must survive a source change");

        st.listeners = false;
        st.relay = false;
        apply(&mut st); // all serve modes off clears the override
        st.listeners = true;
        apply(&mut st);
        assert!(st.caf.is_some());
        st.listeners = false;
        apply(&mut st);
    }
}

#[cfg(target_os = "macos")]
fn acquire() -> Result<Inhibitor, Box<dyn std::error::Error>> {
    Ok(Command::new("/usr/bin/caffeinate")
        .args(["-i", "-s", "-w", &std::process::id().to_string()])
        .spawn()?)
}

#[cfg(target_os = "linux")]
fn acquire() -> Result<Inhibitor, Box<dyn std::error::Error>> {
    let bus = zbus::blocking::Connection::system()?;
    let manager = zbus::blocking::Proxy::new(
        &bus,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    )?;
    let fd: zbus::zvariant::OwnedFd = manager.call(
        "Inhibit",
        &("sleep", "aih", "Serving paired clients", "block"),
    )?;
    Ok(fd.into())
}

#[cfg(windows)]
type Inhibitor = ();
#[cfg(windows)]
fn acquire() -> std::io::Result<Inhibitor> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "sleep inhibition is not supported on Windows",
    ))
}
