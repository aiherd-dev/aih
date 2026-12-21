//! Shared C backend with the Swift client. No subprocess sees a secret.
use super::*;
use core_foundation_sys::{
    array::{CFArrayGetCount, CFArrayGetValueAtIndex, CFArrayRef},
    base::{CFRelease, CFTypeRef},
    string::{
        kCFStringEncodingUTF8, CFStringCreateWithBytes, CFStringGetCString, CFStringGetLength,
        CFStringGetMaximumSizeForEncoding, CFStringRef,
    },
};
#[cfg(feature = "client-cli")]
use std::path::Path;
use std::{ffi::CString, os::unix::ffi::OsStrExt, ptr};

unsafe extern "C" {
    fn SecKeychainOpen(path: *const std::ffi::c_char, keychain: *mut CFTypeRef) -> i32;
    fn SecKeychainGetStatus(keychain: CFTypeRef, status: *mut u32) -> i32;
    fn AIHCredentialCopy(
        domain: CFStringRef,
        key: CFStringRef,
        keychain: CFTypeRef,
        value: *mut CFStringRef,
    ) -> i32;
    fn AIHCredentialSet(
        domain: CFStringRef,
        key: CFStringRef,
        value: CFStringRef,
        keychain: CFTypeRef,
    ) -> i32;
    fn AIHCredentialDelete(domain: CFStringRef, key: CFStringRef, keychain: CFTypeRef) -> i32;
    fn AIHCredentialCopyKeys(
        domain: CFStringRef,
        keychain: CFTypeRef,
        keys: *mut CFArrayRef,
    ) -> i32;
    fn AIHCredentialCopyErrorDescription(status: i32) -> CFStringRef;
    fn AIHCredentialUseStandaloneCLI();
    #[cfg(feature = "client-cli")]
    fn AIHCredentialGrantApp(
        domain: CFStringRef,
        key: CFStringRef,
        keychain: CFTypeRef,
        path: *const std::ffi::c_char,
    ) -> i32;
}

struct Owned(CFTypeRef);
impl Drop for Owned {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { CFRelease(self.0) }
        }
    }
}
impl Owned {
    fn string(s: &str) -> Self {
        Self(
            unsafe {
                CFStringCreateWithBytes(
                    ptr::null(),
                    s.as_ptr(),
                    s.len() as _,
                    kCFStringEncodingUTF8,
                    0,
                )
            }
            .cast(),
        )
    }
    fn as_string(&self) -> CFStringRef {
        self.0.cast()
    }
}
fn decode(value: CFStringRef) -> Result<String> {
    let size = unsafe {
        CFStringGetMaximumSizeForEncoding(CFStringGetLength(value), kCFStringEncodingUTF8)
    };
    let mut bytes = vec![0u8; size as usize + 1];
    if unsafe {
        CFStringGetCString(
            value,
            bytes.as_mut_ptr().cast(),
            bytes.len() as _,
            kCFStringEncodingUTF8,
        )
    } == 0
    {
        return Err(AppError::Client(
            "invalid Keychain credential encoding".into(),
        ));
    }
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(bytes.len());
    String::from_utf8(bytes[..end].to_vec())
        .map_err(|_| AppError::Client("invalid Keychain credential encoding".into()))
}
fn check(status: i32) -> Result<()> {
    if status == 0 {
        return Ok(());
    }
    let mut message = format!("Keychain credential operation failed ({status}).");
    let detail = Owned(unsafe { AIHCredentialCopyErrorDescription(status) }.cast());
    if !detail.0.is_null() {
        if let Ok(detail) = decode(detail.as_string()) {
            message.push(' ');
            message.push_str(&detail);
        }
    }
    Err(AppError::Client(message))
}
pub(super) fn alternate_path() -> Option<std::path::PathBuf> {
    std::env::var_os("AIH_KEYCHAIN").map(|path| {
        let path = std::path::PathBuf::from(path);
        path.canonicalize().unwrap_or(path)
    })
}

fn selected() -> Result<Owned> {
    #[cfg(test)]
    if let Some(keychain) = TEST_KEYCHAIN.with(|keychain| {
        let keychain = keychain.get();
        (!keychain.is_null())
            .then(|| Owned(unsafe { core_foundation_sys::base::CFRetain(keychain) }))
    }) {
        return Ok(keychain);
    }
    let Some(path) = alternate_path() else {
        return Ok(Owned(ptr::null()));
    };
    let path = path.canonicalize().map_err(|error| {
        AppError::Client(format!(
            "Cannot open AIH_KEYCHAIN {}: {error}",
            path.display()
        ))
    })?;
    let path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| AppError::Client("Invalid AIH_KEYCHAIN path".into()))?;
    let mut keychain = ptr::null();
    let status = unsafe { SecKeychainOpen(path.as_ptr(), &mut keychain) };
    let keychain = Owned(keychain);
    check(status)?;
    if keychain.0.is_null() {
        return Err(AppError::Client(
            "AIH_KEYCHAIN did not resolve to a Keychain".into(),
        ));
    }
    Ok(keychain)
}

pub(crate) fn is_locked() -> Result<bool> {
    let keychain = selected()?;
    let mut status = 0;
    check(unsafe { SecKeychainGetStatus(keychain.0, &mut status) })?;
    const KEYCHAIN_UNLOCKED: u32 = 1; // kSecUnlockStateStatus
    Ok(status & KEYCHAIN_UNLOCKED == 0)
}

pub(crate) enum UnlockReason {
    Pair,
    SaveApproved,
    List,
}

pub(crate) fn prompt_to_unlock(reason: UnlockReason) -> Result<()> {
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::process::{Command, Stdio};

    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .ok()
        .filter(|tty| unsafe { libc::tcgetpgrp(tty.as_raw_fd()) == libc::getpgrp() });
    let context = match reason {
        UnlockReason::Pair => "The Mac Keychain is locked. Unlock it to continue pairing.",
        UnlockReason::SaveApproved => {
            "Device approved. Unlock the Mac Keychain to save the connection."
        }
        // Listing can still show each saved herd and its credential error.
        UnlockReason::List if tty.is_none() => return Ok(()),
        UnlockReason::List => "The Mac Keychain is locked. Unlock it to check saved connections.",
    };
    let tty = tty.ok_or_else(|| {
        AppError::Client(format!(
            "{context} Unlock it in Keychain Access or run `security unlock-keychain` in a terminal, then retry with a fresh pairing link. If you set AIH_KEYCHAIN, unlock that file."
        ))
    })?;

    writeln!(&tty, "{context}")?;
    let mut command = Command::new("/usr/bin/security");
    command.arg("unlock-keychain");
    if let Some(path) = alternate_path() {
        command.arg(path);
    }
    let status = command
        .stdin(Stdio::from(tty.try_clone()?))
        .stdout(Stdio::from(tty.try_clone()?))
        .stderr(Stdio::from(tty))
        .status()?;
    if !status.success() || is_locked()? {
        let message = match reason {
            UnlockReason::List => "Keychain unlock did not complete.",
            _ => "Keychain unlock did not complete. Unlock it and retry with a fresh pairing link.",
        };
        return Err(AppError::Client(message.into()));
    }
    Ok(())
}

pub(super) fn read(domain: &str, key: &str) -> Result<Option<String>> {
    let (domain, key) = (Owned::string(domain), Owned::string(key));
    let mut value = ptr::null();
    let keychain = selected()?;
    let status =
        unsafe { AIHCredentialCopy(domain.as_string(), key.as_string(), keychain.0, &mut value) };
    let value = Owned(value.cast());
    if status == -25300 {
        return Ok(None);
    }
    check(status)?;
    decode(value.as_string()).map(Some)
}
pub(super) fn put(domain: &str, key: &str, value: &str) -> Result<()> {
    let (domain, key, value) = (
        Owned::string(domain),
        Owned::string(key),
        Owned::string(value),
    );
    let keychain = selected()?;
    check(unsafe {
        AIHCredentialSet(
            domain.as_string(),
            key.as_string(),
            value.as_string(),
            keychain.0,
        )
    })
}
pub(super) fn remove(domain: &str, key: &str) -> Result<()> {
    let (domain, key) = (Owned::string(domain), Owned::string(key));
    let keychain = selected()?;
    check(unsafe { AIHCredentialDelete(domain.as_string(), key.as_string(), keychain.0) })
}
pub(super) fn list(domain: &str) -> Result<Vec<String>> {
    let domain = Owned::string(domain);
    let mut values = ptr::null();
    let keychain = selected()?;
    check(unsafe { AIHCredentialCopyKeys(domain.as_string(), keychain.0, &mut values) })?;
    let values = Owned(values.cast());
    (0..unsafe { CFArrayGetCount(values.0.cast()) })
        .map(|i| decode(unsafe { CFArrayGetValueAtIndex(values.0.cast(), i) }.cast()))
        .collect()
}

pub(super) fn enable_standalone_cli() {
    unsafe { AIHCredentialUseStandaloneCLI() };
}

#[cfg(feature = "client-cli")]
pub(super) fn grant_app(domain: &str, app: &Path) -> Result<usize> {
    let path = CString::new(app.as_os_str().as_bytes())
        .map_err(|_| AppError::Client("invalid app path".into()))?;
    let keys = list(domain)?;
    let domain = Owned::string(domain);
    let keychain = selected()?;
    let mut granted = 0;
    for name in keys.iter().filter(|name| name.starts_with("aiherdToken:")) {
        let key = Owned::string(name);
        let status = unsafe {
            AIHCredentialGrantApp(
                domain.as_string(),
                key.as_string(),
                keychain.0,
                path.as_ptr(),
            )
        };
        if status != -25300 {
            check(status)?;
            granted += 1;
        }
    }
    Ok(granted)
}

#[cfg(test)]
thread_local! { static TEST_KEYCHAIN: std::cell::Cell<CFTypeRef> = const { std::cell::Cell::new(ptr::null()) }; }
#[cfg(test)]
thread_local! { static TEST_DIRECTORY: std::cell::RefCell<Option<std::path::PathBuf>> = const { std::cell::RefCell::new(None) }; }
#[cfg(test)]
pub(super) fn test_directory() -> Option<std::path::PathBuf> {
    TEST_DIRECTORY.with(|dir| dir.borrow().clone())
}

#[cfg(test)]
pub(super) mod testing {
    use super::*;
    use core_foundation_sys::preferences::{
        CFPreferencesAppSynchronize, CFPreferencesCopyAppValue, CFPreferencesSetAppValue,
    };
    unsafe extern "C" {
        fn SecKeychainCreate(
            path: *const std::ffi::c_char,
            length: u32,
            password: *const std::ffi::c_void,
            prompt: u8,
            access: CFTypeRef,
            keychain: *mut CFTypeRef,
        ) -> i32;
        fn SecKeychainDelete(keychain: CFTypeRef) -> i32;
        fn SecKeychainLock(keychain: CFTypeRef) -> i32;
        fn SecKeychainUnlock(
            keychain: CFTypeRef,
            length: u32,
            password: *const std::ffi::c_void,
            use_password: u8,
        ) -> i32;
        fn SecKeychainGetUserInteractionAllowed(allowed: *mut u8) -> i32;
        fn SecKeychainSetUserInteractionAllowed(allowed: u8) -> i32;
    }
    static RIG_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn denied_access_points_to_signing_instead_of_unlocking() {
        let error = check(-25293).unwrap_err().to_string();
        assert!(error.contains("-25293"));
        assert!(error.contains("denied access to this build of AIHerd"));
        assert!(error.contains("code signature"));
        assert!(!error.contains("unlock"));
    }

    #[test]
    fn ordinary_keychain_errors_include_the_system_description() {
        let status = -25299; // errSecDuplicateItem
        let prefix = format!("Keychain credential operation failed ({status}). ");
        let error = check(status).unwrap_err().to_string();
        let detail = error.strip_prefix(&prefix).unwrap();
        assert!(!detail.is_empty());
        assert!(!detail.starts_with("OSStatus "));
    }

    pub struct Rig {
        keychain: Owned,
        _dir: tempfile::TempDir,
        pub domain: String,
        interaction: u8,
        _serial: std::sync::MutexGuard<'static, ()>,
    }
    impl Rig {
        pub fn new() -> Self {
            let serial = RIG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let mut interaction = 0;
            check(unsafe { SecKeychainGetUserInteractionAllowed(&mut interaction) }).unwrap();
            check(unsafe { SecKeychainSetUserInteractionAllowed(0) }).unwrap();
            let dir = tempfile::Builder::new()
                .prefix("aih-keychain-test-")
                .tempdir()
                .unwrap();
            let path =
                std::ffi::CString::new(dir.path().join("test.keychain").to_str().unwrap()).unwrap();
            let mut keychain = ptr::null();
            check(unsafe {
                SecKeychainCreate(
                    path.as_ptr(),
                    7,
                    b"fixture".as_ptr().cast(),
                    0,
                    ptr::null(),
                    &mut keychain,
                )
            })
            .unwrap();
            TEST_KEYCHAIN.with(|slot| {
                assert!(slot.get().is_null());
                slot.set(keychain);
            });
            TEST_DIRECTORY.with(|slot| *slot.borrow_mut() = Some(dir.path().to_owned()));
            Self {
                keychain: Owned(keychain),
                _dir: dir,
                interaction,
                _serial: serial,
                domain: format!(
                    "dev.aiherd.keychain-test-{}",
                    aih_ohttp::hex(&aih_ohttp::rand_bytes::<16>())
                ),
            }
        }
        pub fn legacy(&self, key: &str, value: Option<&str>) {
            let (domain, key) = (Owned::string(&self.domain), Owned::string(key));
            let value = value.map(Owned::string);
            unsafe {
                CFPreferencesSetAppValue(
                    key.as_string(),
                    value.as_ref().map_or(ptr::null(), |v| v.0),
                    domain.as_string(),
                );
                assert_ne!(CFPreferencesAppSynchronize(domain.as_string()), 0);
            }
        }
        pub fn preference(&self, key: &str) -> Option<String> {
            let (domain, key) = (Owned::string(&self.domain), Owned::string(key));
            let value =
                Owned(unsafe { CFPreferencesCopyAppValue(key.as_string(), domain.as_string()) });
            (!value.0.is_null()).then(|| decode(value.as_string()).unwrap())
        }
        pub fn lock(&self) {
            check(unsafe { SecKeychainLock(self.keychain.0) }).unwrap();
        }
        pub fn unlock(&self) {
            check(unsafe { SecKeychainUnlock(self.keychain.0, 7, b"fixture".as_ptr().cast(), 1) })
                .unwrap();
        }
    }
    impl Drop for Rig {
        fn drop(&mut self) {
            if let Ok(keys) = list(&self.domain) {
                for key in keys {
                    self.legacy(&key, None);
                }
            }
            self.legacy("unrelated", None);
            TEST_KEYCHAIN.with(|slot| slot.set(ptr::null()));
            TEST_DIRECTORY.with(|slot| *slot.borrow_mut() = None);
            unsafe {
                SecKeychainDelete(self.keychain.0);
                SecKeychainSetUserInteractionAllowed(self.interaction);
            }
        }
    }
}
