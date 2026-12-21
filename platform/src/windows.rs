//! Windows private storage. ACL checks use opened handles, never pathname-only checks.
use std::{
    fs::{self, File},
    io::{self, Read, Write},
    os::windows::{
        ffi::OsStrExt,
        io::{AsRawHandle, FromRawHandle},
    },
    path::{Path, PathBuf},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
    System::Threading::*,
};
fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}
fn ok(v: i32) -> io::Result<()> {
    if v == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
fn sid_text(sid: PSID) -> io::Result<String> {
    unsafe {
        let mut out = std::ptr::null_mut();
        ok(ConvertSidToStringSidW(sid, &mut out))?;
        let mut n = 0;
        while *out.add(n) != 0 {
            n += 1;
        }
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(out, n));
        LocalFree(out.cast());
        Ok(s)
    }
}
pub fn user_sid() -> io::Result<String> {
    process_sid(std::process::id())
}
pub fn process_sid(pid: u32) -> io::Result<String> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return Err(io::Error::last_os_error());
        }
        let process = File::from_raw_handle(handle);
        let mut token = std::ptr::null_mut();
        ok(OpenProcessToken(
            process.as_raw_handle(),
            TOKEN_QUERY,
            &mut token,
        ))?;
        let token = File::from_raw_handle(token);
        let mut n = 0;
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            std::ptr::null_mut(),
            0,
            &mut n,
        );
        let mut buf = vec![0usize; (n as usize).div_ceil(std::mem::size_of::<usize>())];
        ok(GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            buf.as_mut_ptr().cast(),
            n,
            &mut n,
        ))?;
        sid_text((*(buf.as_ptr() as *const TOKEN_USER)).User.Sid)
    }
}
/// The virtual account belongs to exactly one SCM registration. Looking up
/// NT SERVICE by name keeps arbitrary accounts and service-group SIDs out.
pub fn virtual_service_sid(name: &str) -> io::Result<String> {
    if name.is_empty()
        || name.len() > 200
        || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid Windows service name",
        ));
    }
    let account = wide(std::ffi::OsStr::new(&format!(r"NT SERVICE\{name}")));
    let mut sid = [0usize; 9]; // SECURITY_MAX_SID_SIZE (68 bytes), aligned on x64.
    let mut sid_size = std::mem::size_of_val(&sid) as u32;
    let mut domain = [0u16; 256];
    let mut domain_size = domain.len() as u32;
    let mut kind = 0;
    unsafe {
        ok(LookupAccountNameW(
            std::ptr::null(),
            account.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut sid_size,
            domain.as_mut_ptr(),
            &mut domain_size,
            &mut kind,
        ))?;
        let text = sid_text(sid.as_mut_ptr().cast())?;
        if !text.starts_with("S-1-5-80-") || text == "S-1-5-80-0" {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "not an individual service account",
            ));
        }
        Ok(text)
    }
}

pub fn gateway_service_account(name: &str, account: &std::ffi::OsStr) -> bool {
    let account = account.to_string_lossy();
    account.eq_ignore_ascii_case(r"NT AUTHORITY\LocalService")
        || account.eq_ignore_ascii_case(&format!(r"NT SERVICE\{name}"))
}

/// Identify the creating account of a kernel named pipe using the connected
/// handle. A caller cannot assign another account as owner without privilege.
pub fn pipe_owner(pipe: &impl AsRawHandle) -> io::Result<String> {
    unsafe {
        let mut owner = std::ptr::null_mut();
        let mut sd = std::ptr::null_mut();
        let rc = GetSecurityInfo(
            pipe.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        );
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let result = if owner.is_null() {
            Err(io::Error::other("pipe lacks an owner"))
        } else {
            sid_text(owner)
        };
        LocalFree(sd);
        result
    }
}

fn desktop_token(token: &File) -> io::Result<(String, u32)> {
    fn information(token: &File, class: TOKEN_INFORMATION_CLASS) -> io::Result<Vec<usize>> {
        let mut n = 0;
        unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                class,
                std::ptr::null_mut(),
                0,
                &mut n,
            );
            if n == 0 || n > 65536 {
                return Err(io::Error::last_os_error());
            }
            let mut bytes = vec![0usize; (n as usize).div_ceil(std::mem::size_of::<usize>())];
            ok(GetTokenInformation(
                token.as_raw_handle(),
                class,
                bytes.as_mut_ptr().cast(),
                n,
                &mut n,
            ))?;
            Ok(bytes)
        }
    }
    let user = information(token, TokenUser)?;
    let integrity = information(token, TokenIntegrityLevel)?;
    let session = information(token, TokenSessionId)?;
    unsafe {
        let user = sid_text((*(user.as_ptr() as *const TOKEN_USER)).User.Sid)?;
        let level = sid_text(
            (*(integrity.as_ptr() as *const TOKEN_MANDATORY_LABEL))
                .Label
                .Sid,
        )?;
        let session = *(session.as_ptr() as *const u32);
        let groups = information(token, TokenGroups)?;
        let groups = &*(groups.as_ptr() as *const TOKEN_GROUPS);
        let interactive =
            std::slice::from_raw_parts(groups.Groups.as_ptr(), groups.GroupCount as usize)
                .iter()
                .any(|group| {
                    group.Attributes
                        & windows_sys::Win32::System::SystemServices::SE_GROUP_ENABLED as u32
                        != 0
                        && IsWellKnownSid(group.Sid, WinInteractiveSid) != 0
                });
        let ui_access = information(token, TokenUIAccess)?;
        if !interactive
            || *(ui_access.as_ptr() as *const u32) != 0
            || session == 0
            || !(user.starts_with("S-1-5-21-") || user.starts_with("S-1-12-1-"))
            || !level
                .strip_prefix("S-1-16-")
                .and_then(|n| n.parse::<u32>().ok())
                .is_some_and(|n| (8192..12288).contains(&n))
        {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "an ordinary interactive desktop token is required",
            ));
        }
        Ok((user, session))
    }
}

pub fn current_desktop() -> io::Result<(String, u32)> {
    process_desktop(std::process::id())
}

/// Verify an ordinary desktop token before including its console in an installer grant.
pub fn process_desktop(pid: u32) -> io::Result<(String, u32)> {
    unsafe {
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if process.is_null() {
            return Err(io::Error::last_os_error());
        }
        let process = File::from_raw_handle(process);
        let mut token = std::ptr::null_mut();
        ok(OpenProcessToken(
            process.as_raw_handle(),
            TOKEN_QUERY,
            &mut token,
        ))?;
        desktop_token(&File::from_raw_handle(token))
    }
}

/// The caller must first read a message from the connected client. The client
/// opens with identification SQOS. Revert before inspecting the captured token.
pub fn desktop_pipe_client(pipe: &impl AsRawHandle) -> io::Result<(String, u32)> {
    use windows_sys::Win32::System::Pipes::{
        GetNamedPipeClientSessionId, ImpersonateNamedPipeClient,
    };
    unsafe {
        let pipe = pipe.as_raw_handle();
        let mut session = 0;
        ok(GetNamedPipeClientSessionId(pipe, &mut session))?;
        ok(ImpersonateNamedPipeClient(pipe))?;
        let mut handle = std::ptr::null_mut();
        let opened = ok(OpenThreadToken(
            GetCurrentThread(),
            TOKEN_QUERY,
            1,
            &mut handle,
        ));
        if RevertToSelf() == 0 {
            std::process::abort()
        }
        opened?;
        let identity = desktop_token(&File::from_raw_handle(handle))?;
        if session != identity.1 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "desktop pipe session mismatch",
            ));
        }
        Ok(identity)
    }
}

/// Accept a resolvable Windows user, never a group or an injected SDDL fragment.
pub fn desktop_user_sid(text: &str) -> io::Result<String> {
    if text.contains('\0') {
        return Err(io::Error::other("invalid desktop user SID"));
    }
    unsafe {
        let mut sid = std::ptr::null_mut();
        ok(ConvertStringSidToSidW(
            wide(std::ffi::OsStr::new(text)).as_ptr(),
            &mut sid,
        ))?;
        let result = (|| {
            let (mut names, mut domains, mut kind) = (0, 0, 0);
            LookupAccountSidW(
                std::ptr::null(),
                sid,
                std::ptr::null_mut(),
                &mut names,
                std::ptr::null_mut(),
                &mut domains,
                &mut kind,
            );
            let mut name = vec![0; names as usize];
            let mut domain = vec![0; domains as usize];
            ok(LookupAccountSidW(
                std::ptr::null(),
                sid,
                name.as_mut_ptr(),
                &mut names,
                domain.as_mut_ptr(),
                &mut domains,
                &mut kind,
            ))?;
            if kind != SidTypeUser {
                return Err(io::Error::other(
                    "desktop access requires a user SID, not a group",
                ));
            }
            sid_text(sid)
        })();
        LocalFree(sid);
        result
    }
}
/// Own the descriptor for the full duration of the object creation call.
pub struct PrivateSecurity(*mut std::ffi::c_void);
fn canonical_sid(text: &str) -> io::Result<String> {
    if text.contains('\0') {
        return Err(io::Error::other("invalid SID"));
    }
    unsafe {
        let mut sid = std::ptr::null_mut();
        ok(ConvertStringSidToSidW(
            wide(std::ffi::OsStr::new(text)).as_ptr(),
            &mut sid,
        ))?;
        let result = sid_text(sid);
        LocalFree(sid);
        result
    }
}
impl PrivateSecurity {
    pub fn new() -> io::Result<Self> {
        Self::pipe_client(None)
    }
    /// Pipe-only access: the desktop user can exchange data but cannot create
    /// server instances. This descriptor must never be used for private storage.
    pub fn pipe_client(desktop_user: Option<&str>) -> io::Result<Self> {
        let extra = desktop_user
            // The installer validates that this is a user. Stored SCM SIDs
            // remain usable offline or after an account is deleted: no other
            // account can inherit the deleted identity's pipe access.
            .map(canonical_sid)
            .transpose()?
            .map(|sid| format!("(A;;0x12019b;;;{sid})"))
            .unwrap_or_default();
        let s = wide(std::ffi::OsStr::new(&format!(
            "D:P(A;OICI;FA;;;{})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA){extra}",
            user_sid()?
        )));
        unsafe {
            let mut p = std::ptr::null_mut();
            ok(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                s.as_ptr(),
                SDDL_REVISION_1,
                &mut p,
                std::ptr::null_mut(),
            ))?;
            Ok(Self(p))
        }
    }
    /// Reuse a previous worker root only after checking its ownership and access
    /// rules against this installation's virtual account.
    pub fn validate_service_directory(path: &Path, service: &str) -> io::Result<()> {
        require_service_administrator()?;
        open_for_account(
            path,
            READ_CONTROL,
            OPEN_EXISTING,
            true,
            &virtual_service_sid(service)?,
        )
        .map(drop)
    }
    /// Create a new private worker directory directly with its final DACL.
    pub fn create_service_directory(path: &Path, service: &str) -> io::Result<()> {
        require_service_administrator()?;
        if !path.is_absolute() {
            return Err(io::Error::other("worker directory must be absolute"));
        }
        reject_reparse(path)?;
        let sid = virtual_service_sid(service)?;
        let descriptor = format!("O:BAD:P(A;OICI;FA;;;{sid})(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        unsafe {
            let mut raw = std::ptr::null_mut();
            ok(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(std::ffi::OsStr::new(&descriptor)).as_ptr(),
                SDDL_REVISION_1,
                &mut raw,
                std::ptr::null_mut(),
            ))?;
            let descriptor = Self(raw);
            let attr = descriptor.attributes();
            if CreateDirectoryW(wide(path.as_os_str()).as_ptr(), &attr) == 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
    pub fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }
}
impl Drop for PrivateSecurity {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}
fn validate_for_account(f: &File, directory: bool, account: &str) -> io::Result<()> {
    unsafe {
        let mut info = std::mem::zeroed::<BY_HANDLE_FILE_INFORMATION>();
        ok(GetFileInformationByHandle(f.as_raw_handle(), &mut info))?;
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
            || (!directory && info.nNumberOfLinks != 1)
        {
            return Err(io::Error::other(
                "private object is a reparse point, wrong type, or has multiple links",
            ));
        }
        let mut owner = std::ptr::null_mut();
        let mut acl = std::ptr::null_mut();
        let mut sd = std::ptr::null_mut();
        let rc = GetSecurityInfo(
            f.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut acl,
            std::ptr::null_mut(),
            &mut sd,
        );
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        let result = (|| {
            let allowed = |s: &str| s == account || s == "S-1-5-18" || s == "S-1-5-32-544";
            if owner.is_null() || !allowed(&sid_text(owner)?) || acl.is_null() {
                return Err(io::Error::other(
                    "private object has unsafe owner or unrestricted ACL",
                ));
            }
            for i in 0..(*acl).AceCount {
                let mut ace = std::ptr::null_mut();
                ok(GetAce(acl, i as u32, &mut ace))?;
                let h = &*(ace as *const ACE_HEADER);
                if h.AceType != 0 {
                    return Err(io::Error::other("unsupported private ACL entry"));
                }
                let a = &*(ace as *const ACCESS_ALLOWED_ACE);
                if !allowed(&sid_text((&a.SidStart as *const u32).cast_mut().cast())?) {
                    return Err(io::Error::other(
                        "private object grants access to another account",
                    ));
                }
            }
            Ok(())
        })();
        LocalFree(sd);
        result
    }
}
fn reject_reparse(path: &Path) -> io::Result<()> {
    use std::os::windows::fs::MetadataExt;
    for p in path.ancestors() {
        if let Ok(m) = fs::symlink_metadata(p) {
            if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err(io::Error::other("private path contains a reparse point"));
            }
        }
    }
    Ok(())
}
fn open(path: &Path, access: u32, disposition: u32, dir: bool) -> io::Result<File> {
    open_for_account(path, access, disposition, dir, &user_sid()?)
}

fn open_for_account(
    path: &Path,
    access: u32,
    disposition: u32,
    dir: bool,
    account: &str,
) -> io::Result<File> {
    reject_reparse(path)?;
    let security = PrivateSecurity::new()?;
    let attr = security.attributes();
    let name = wide(path.as_os_str());
    unsafe {
        let handle = CreateFileW(
            name.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &attr,
            disposition,
            FILE_FLAG_OPEN_REPARSE_POINT | if dir { FILE_FLAG_BACKUP_SEMANTICS } else { 0 },
            std::ptr::null_mut(),
        );
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let f = File::from_raw_handle(handle);
        validate_for_account(&f, dir, account)?;
        Ok(f)
    }
}
pub fn home() -> io::Result<PathBuf> {
    std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .ok_or_else(|| io::Error::other("USERPROFILE must be absolute"))
}
#[derive(Clone, Copy)]
pub enum Root {
    Config,
    Data,
    State,
    Cache,
}
pub fn root(kind: Root) -> PathBuf {
    root_checked(kind).expect("private aiherd directory")
}
pub fn root_checked(_: Root) -> io::Result<PathBuf> {
    let p = match std::env::var_os("AIHERD_ROOT_DIR") {
        Some(path) => PathBuf::from(path),
        None => match std::env::var_os("LOCALAPPDATA") {
            Some(path) => PathBuf::from(path).join("aiherd"),
            None => home()?.join("AppData/Local/aiherd"),
        },
    };
    private_dir(&p)?;
    Ok(p)
}
pub fn private_dir(path: &Path) -> io::Result<()> {
    if !path.is_absolute() {
        return Err(io::Error::other("private path must be absolute"));
    }
    reject_reparse(path)?;
    if !path.exists() {
        if let Some(parent) = path.parent() {
            if !parent.exists() {
                private_dir(parent)?;
            }
        }
        let security = PrivateSecurity::new()?;
        let attr = security.attributes();
        let name = wide(path.as_os_str());
        unsafe {
            if CreateDirectoryW(name.as_ptr(), &attr) == 0
                && io::Error::last_os_error().raw_os_error() != Some(ERROR_ALREADY_EXISTS as i32)
            {
                return Err(io::Error::last_os_error());
            }
        }
    }
    validate_private_dir(path)
}
pub fn validate_private_dir(path: &Path) -> io::Result<()> {
    open(path, READ_CONTROL, OPEN_EXISTING, true).map(drop)
}
pub fn runtime_dir() -> io::Result<PathBuf> {
    Ok(root(Root::State))
}
pub fn runtime_candidate() -> PathBuf {
    root(Root::State)
}
pub struct Lock(File);
impl Lock {
    pub fn acquire(p: &Path) -> io::Result<Self> {
        let f = open(
            p,
            GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
            OPEN_ALWAYS,
            false,
        )?;
        f.lock()?;
        Ok(Self(f))
    }
    pub fn try_acquire(p: &Path) -> io::Result<Self> {
        let f = open(
            p,
            GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
            OPEN_ALWAYS,
            false,
        )?;
        f.try_lock().map_err(io::Error::from)?;
        Ok(Self(f))
    }
}
impl Drop for Lock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}
pub fn open_private_bounded(path: &Path, limit: u64) -> io::Result<File> {
    let f = open(path, GENERIC_READ | READ_CONTROL, OPEN_EXISTING, false)?;
    if f.metadata()?.len() > limit {
        return Err(io::Error::other("private record exceeds byte limit"));
    }
    Ok(f)
}
pub fn read_private(path: &Path) -> io::Result<Vec<u8>> {
    read_private_bounded(path, usize::MAX)
}
pub fn read_private_bounded(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    let f = open_private_bounded(path, limit as u64)?;
    read_bounded(f, limit)
}

fn read_bounded(f: File, limit: usize) -> io::Result<Vec<u8>> {
    let mut b = Vec::new();
    f.take((limit as u64).saturating_add(1))
        .read_to_end(&mut b)?;
    if b.len() > limit {
        return Err(io::Error::other("private record exceeds byte limit"));
    }
    Ok(b)
}

fn require_service_administrator() -> io::Result<()> {
    if user_sid()? == "S-1-5-18" {
        return Ok(());
    }
    // Filtered desktop administrator tokens have this group disabled. Checking
    // enabled membership also respects any active impersonation token.
    unsafe {
        let mut sid = [0u8; 68];
        let mut size = sid.len() as u32;
        ok(CreateWellKnownSid(
            WinBuiltinAdministratorsSid,
            std::ptr::null_mut(),
            sid.as_mut_ptr().cast(),
            &mut size,
        ))?;
        let mut member = 0;
        ok(CheckTokenMembership(
            std::ptr::null_mut(),
            sid.as_ptr().cast_mut().cast(),
            &mut member,
        ))?;
        if member == 0 {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "reading service-private state requires an elevated administrator",
            ));
        }
    }
    Ok(())
}

/// A service coordinator calls this only for the root selected by validated SCM
/// configuration. Ordinary user-store validation never includes LocalService.
pub fn validate_private_dir_for_service(path: &Path) -> io::Result<()> {
    require_service_administrator()?;
    if !path.is_absolute() {
        return Err(io::Error::other("service-private paths must be absolute"));
    }
    open_for_account(path, READ_CONTROL, OPEN_EXISTING, true, "S-1-5-19").map(drop)
}

/// Read an explicitly selected LocalService record using its original opened
/// handle and strict LocalService/SYSTEM/Administrators owner and ACL checks.
/// This is never an ambient override for normal current-account private reads.
pub fn read_private_bounded_for_service(path: &Path, limit: usize) -> io::Result<Vec<u8>> {
    require_service_administrator()?;
    if !path.is_absolute() {
        return Err(io::Error::other("service-private paths must be absolute"));
    }
    let f = open_for_account(
        path,
        GENERIC_READ | READ_CONTROL,
        OPEN_EXISTING,
        false,
        "S-1-5-19",
    )?;
    if f.metadata()?.len() > limit as u64 {
        return Err(io::Error::other("private record exceeds byte limit"));
    }
    read_bounded(f, limit)
}
pub fn create_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut f = open(
        path,
        GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
        CREATE_NEW,
        false,
    )?;
    f.write_all(data)?;
    f.sync_all()
}
pub fn atomic_write(path: &Path, data: &[u8]) -> io::Result<()> {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    let parent = path
        .parent()
        .ok_or_else(|| io::Error::other("missing parent"))?;
    private_dir(parent)?;
    if path.exists() {
        read_private(path)?;
    }
    let tmp = parent.join(format!(
        ".aih-{}-{}.tmp",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let result = (|| {
        create_private(&tmp, data)?;
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(tmp);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rig() -> PathBuf {
        use std::sync::atomic::{AtomicU64, Ordering};
        static N: AtomicU64 = AtomicU64::new(0);
        let p = std::env::temp_dir().join(format!(
            "aih-storage-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        private_dir(&p).unwrap();
        p
    }
    #[test]
    fn desktop_access_accepts_users_and_rejects_groups_and_sddl() {
        let sid = user_sid().unwrap();
        assert_eq!(desktop_user_sid(&sid).unwrap(), sid);
        for invalid in [
            "S-1-1-0",
            "S-1-5-32-545",
            "S-1-5-32-544",
            "S-1-5-19)(A;;FA;;;WD)",
        ] {
            assert!(desktop_user_sid(invalid).is_err(), "accepted {invalid}");
        }
        // A previously authorized SID can outlive name resolution. Kernel ACL
        // enforcement must keep working without weakening the stored identity.
        assert!(PrivateSecurity::pipe_client(Some("S-1-5-21-1-2-3-1234")).is_ok());
        assert!(PrivateSecurity::pipe_client(Some("S-1-5-19)(A;;FA;;;WD)")).is_err());
    }
    #[test]
    fn private_records_replace_and_bound_reads() {
        let p = rig();
        let f = p.join("record");
        atomic_write(&f, b"one").unwrap();
        atomic_write(&f, b"two").unwrap();
        assert_eq!(read_private(&f).unwrap(), b"two");
        assert!(read_private_bounded(&f, 2).is_err());
        fs::remove_dir_all(p).unwrap();
    }
    #[test]
    fn locks_exclude_independent_handles() {
        let p = rig();
        let file = p.join("lock");
        let a = Lock::acquire(&file).unwrap();
        assert!(Lock::try_acquire(&file).is_err());
        drop(a);
        assert!(Lock::try_acquire(&file).is_ok());
        fs::remove_dir_all(p).unwrap();
    }
    #[test]
    fn credential_store_and_signing_generation_survive_reopen() {
        let p = rig();
        let path = p.join("credentials.json");
        let store = crate::CredentialStore::new(path.clone());
        store
            .put(
                "test",
                crate::Credential {
                    id: "id".into(),
                    secret: "secret".into(),
                },
            )
            .unwrap();
        assert_eq!(
            crate::CredentialStore::new(path)
                .get("test")
                .unwrap()
                .unwrap()
                .id,
            "id"
        );
        let seq = p.join("seq.json");
        let first = crate::SequenceIssuer::start(seq.clone()).unwrap();
        assert_eq!(first.next(10).unwrap(), 10);
        let second = crate::SequenceIssuer::start(seq).unwrap();
        assert!(first.next(0).is_err());
        assert_eq!(second.next(0).unwrap(), 11);
        fs::remove_dir_all(p).unwrap();
    }
    #[test]
    fn encrypted_credentials_survive_reopen_migrate_and_reject_tampering() {
        let p = rig();
        let path = p.join("ui-credentials.dpapi");
        let credential = crate::Credential {
            id: "route".into(),
            secret: "sensitive-pairing-credential".into(),
        };
        // An explicitly imported legacy record is still private, then becomes
        // encrypted at its first mutation. Other CLI stores are not migrated.
        crate::CredentialStore::new(path.clone())
            .put("herd", credential.clone())
            .unwrap();
        let encrypted = crate::CredentialStore::encrypted(path.clone());
        assert_eq!(encrypted.get("herd").unwrap(), Some(credential.clone()));
        encrypted.put("other", credential.clone()).unwrap();
        let mut bytes = read_private(&path).unwrap();
        assert!(bytes.starts_with(CREDENTIAL_MAGIC));
        assert!(!bytes
            .windows(credential.secret.len())
            .any(|w| w == credential.secret.as_bytes()));
        assert_eq!(
            crate::CredentialStore::encrypted(path.clone())
                .get("herd")
                .unwrap(),
            Some(credential)
        );
        *bytes.last_mut().unwrap() ^= 1;
        atomic_write(&path, &bytes).unwrap();
        assert!(encrypted.get("herd").is_err());
        fs::remove_dir_all(p).unwrap();
    }
}

const CREDENTIAL_MAGIC: &[u8] = b"AIHERD-DPAPI-1\0";
fn credential_crypt(input: &[u8], encrypt: bool) -> io::Result<Vec<u8>> {
    use windows_sys::Win32::Security::Cryptography::{
        CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
    };
    let blob = CRYPT_INTEGER_BLOB {
        cbData: input
            .len()
            .try_into()
            .map_err(|_| io::Error::other("credential store too large"))?,
        pbData: input.as_ptr().cast_mut(),
    };
    let context = b"aiherd.windows-ui.credentials.v1";
    let entropy = CRYPT_INTEGER_BLOB {
        cbData: context.len() as u32,
        pbData: context.as_ptr().cast_mut(),
    };
    let mut output = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: std::ptr::null_mut(),
    };
    unsafe {
        let success = if encrypt {
            CryptProtectData(
                &blob,
                std::ptr::null(),
                &entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        } else {
            CryptUnprotectData(
                &blob,
                std::ptr::null_mut(),
                &entropy,
                std::ptr::null(),
                std::ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut output,
            )
        };
        ok(success)?;
        let result = if output.cbData == 0 {
            Vec::new()
        } else {
            std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec()
        };
        if !output.pbData.is_null() {
            std::ptr::write_bytes(output.pbData, 0, output.cbData as usize);
            LocalFree(output.pbData.cast());
        }
        Ok(result)
    }
}
pub(crate) fn protect_credentials(input: &[u8]) -> io::Result<Vec<u8>> {
    let mut bytes = CREDENTIAL_MAGIC.to_vec();
    bytes.extend(credential_crypt(input, true)?);
    Ok(bytes)
}
pub(crate) fn unprotect_credentials(input: &[u8]) -> io::Result<Vec<u8>> {
    match input.strip_prefix(CREDENTIAL_MAGIC) {
        Some(bytes) => credential_crypt(bytes, false),
        // Explicit encrypted stores can import a legacy private JSON record.
        // The next mutation replaces it atomically with current-user DPAPI.
        None => Ok(input.to_vec()),
    }
}
