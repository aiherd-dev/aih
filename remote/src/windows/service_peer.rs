//! Narrow privileged admission to a retained service guardian. Environment is
//! only an endpoint selector; SCM, caller token, peer token and image ACLs supply trust.
use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsRawHandle, FromRawHandle},
    },
    path::{Component, Path, PathBuf},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
    System::{
        SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE},
        Threading::*,
    },
    UI::Shell::CommandLineToArgvW,
};

const LOCAL_SERVICE: &str = "S-1-5-19";
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
fn denied(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, message)
}
fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain(Some(0)).collect()
}
fn ok(value: i32) -> io::Result<()> {
    if value == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn sid_text(sid: PSID) -> io::Result<String> {
    unsafe {
        let mut text = std::ptr::null_mut();
        ok(ConvertSidToStringSidW(sid, &mut text))?;
        let mut len = 0;
        while *text.add(len) != 0 {
            len += 1;
        }
        let result = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        Ok(result)
    }
}
fn token(process: &File) -> io::Result<File> {
    let mut value = std::ptr::null_mut();
    unsafe {
        ok(OpenProcessToken(
            process.as_raw_handle(),
            TOKEN_QUERY,
            &mut value,
        ))?;
        Ok(File::from_raw_handle(value))
    }
}
fn token_sid(token: &File) -> io::Result<String> {
    unsafe {
        let mut size = 0;
        GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            std::ptr::null_mut(),
            0,
            &mut size,
        );
        let mut data = vec![0usize; (size as usize).div_ceil(std::mem::size_of::<usize>())];
        ok(GetTokenInformation(
            token.as_raw_handle(),
            TokenUser,
            data.as_mut_ptr().cast(),
            size,
            &mut size,
        ))?;
        sid_text((*(data.as_ptr() as *const TOKEN_USER)).User.Sid)
    }
}
fn process(pid: u32) -> io::Result<File> {
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if handle.is_null() {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { File::from_raw_handle(handle) })
}

/// Filtered administrator tokens do not qualify. SYSTEM is explicitly trusted.
pub fn elevated_administrator() -> io::Result<bool> {
    let process = process(std::process::id())?;
    let token = token(&process)?;
    if token_sid(&token)? == "S-1-5-18" {
        return Ok(true);
    }
    unsafe {
        let mut elevation: TOKEN_ELEVATION = std::mem::zeroed();
        let mut size = 0;
        ok(GetTokenInformation(
            token.as_raw_handle(),
            TokenElevation,
            (&mut elevation as *mut TOKEN_ELEVATION).cast(),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut size,
        ))?;
        if elevation.TokenIsElevated == 0 {
            return Ok(false);
        }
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
        Ok(member != 0)
    }
}

/// Exact configured guardian only; never infer a base by stripping arbitrary suffixes.
pub fn selected_guardian_service(path: &str, base: &str) -> Option<String> {
    const PREFIX: &str = r"\\.\pipe\aiherd-service-";
    let name = base.get(PREFIX.len()..)?;
    if !base.get(..PREFIX.len())?.eq_ignore_ascii_case(PREFIX)
        || name.is_empty()
        || base.len() > 200
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"-_.".contains(&c))
        || !path.eq_ignore_ascii_case(&format!("{base}-ssh-guardian"))
    {
        return None;
    }
    Some(name.to_owned())
}

pub fn guardian_image_name(name: &str) -> bool {
    if name.eq_ignore_ascii_case("aih.exe") {
        return true;
    }
    let lower = name.to_ascii_lowercase();
    let Some(numbers) = lower
        .strip_prefix("aih-retired-")
        .and_then(|s| s.strip_suffix(".exe"))
    else {
        return false;
    };
    let Some((pid, stamp)) = numbers.split_once('-') else {
        return false;
    };
    !pid.is_empty()
        && !stamp.is_empty()
        && pid.bytes().all(|c| c.is_ascii_digit())
        && stamp.bytes().all(|c| c.is_ascii_digit())
}

fn command_args(command: &OsStr) -> io::Result<Vec<OsString>> {
    unsafe {
        let mut count = 0;
        let argv = CommandLineToArgvW(wide(command).as_ptr(), &mut count);
        if argv.is_null() {
            return Err(io::Error::last_os_error());
        }
        let args = std::slice::from_raw_parts(argv, count as usize)
            .iter()
            .map(|&arg| {
                let mut len = 0;
                while *arg.add(len) != 0 {
                    len += 1;
                }
                OsString::from_wide(std::slice::from_raw_parts(arg, len))
            })
            .collect();
        LocalFree(argv.cast());
        Ok(args)
    }
}
fn configured_image(name: &str) -> io::Result<PathBuf> {
    use clap::Parser;
    use windows_service::{
        service::{ServiceAccess, ServiceType},
        service_manager::{ServiceManager, ServiceManagerAccess},
    };
    #[derive(Parser)]
    struct Run {
        #[arg(long)]
        name: String,
        #[arg(long)]
        root: PathBuf,
        #[arg(long)]
        proxy: Option<String>,
        #[arg(long)]
        scratch: bool,
        #[arg(long)]
        desktop_user_sid: Option<String>,
        #[arg(long)]
        desktop_capture: Option<String>,
    }
    let error = |_: windows_service::Error| denied("cannot verify the selected SCM service");
    let manager = ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .map_err(error)?;
    let service = manager
        .open_service(name, ServiceAccess::QUERY_CONFIG)
        .map_err(error)?;
    let config = service.query_config().map_err(error)?;
    if !config.service_type.contains(ServiceType::OWN_PROCESS)
        || !config.account_name.is_some_and(|s| {
            s.to_string_lossy()
                .eq_ignore_ascii_case(r"NT AUTHORITY\LocalService")
        })
    {
        return Err(denied("selected SCM service is not a LocalService gateway"));
    }
    let args = command_args(config.executable_path.as_os_str())?;
    if args.get(1).and_then(|s| s.to_str()) != Some("service")
        || args.get(2).and_then(|s| s.to_str()) != Some("run")
    {
        return Err(denied(
            "selected SCM service is not configured as an AIHerd gateway",
        ));
    }
    let run = Run::try_parse_from(&args[2..]).map_err(|_| denied("invalid AIHerd SCM command"))?;
    let image = PathBuf::from(&args[0]);
    if run.name != name
        || !run.root.is_absolute()
        || !image.is_absolute()
        || !image
            .file_name()
            .is_some_and(|s| s.to_string_lossy().eq_ignore_ascii_case("aih.exe"))
    {
        return Err(denied("SCM gateway name or executable does not match"));
    }
    Ok(image)
}

fn trusted_sid(sid: &str, caller: &str) -> bool {
    sid == "S-1-5-18" || sid == "S-1-5-32-544" || sid == TRUSTED_INSTALLER || sid == caller
}
// Creating a new sibling in an ancestor (e.g. C:\) cannot replace an existing
// held component. Delete-child, ownership/DACL changes and attribute writes can.
fn dangerous_access(mask: u32, leaf: bool) -> bool {
    let mut dangerous = DELETE
        | WRITE_DAC
        | WRITE_OWNER
        | GENERIC_ALL
        | GENERIC_WRITE
        | FILE_DELETE_CHILD
        | FILE_WRITE_ATTRIBUTES
        | FILE_WRITE_EA;
    if leaf {
        dangerous |= FILE_WRITE_DATA | FILE_APPEND_DATA;
    }
    mask & dangerous != 0
}
fn validate_acl(file: &File, caller: &str, leaf: bool, data_ancestor: bool) -> io::Result<()> {
    unsafe {
        let mut owner = std::ptr::null_mut();
        let mut acl = std::ptr::null_mut();
        let mut sd = std::ptr::null_mut();
        let result = GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            &mut acl,
            std::ptr::null_mut(),
            &mut sd,
        );
        if result != 0 {
            return Err(io::Error::from_raw_os_error(result as i32));
        }
        let check = (|| {
            if owner.is_null() || acl.is_null() || !trusted_sid(&sid_text(owner)?, caller) {
                return Err(denied(
                    "service image path has an untrusted owner or unrestricted ACL",
                ));
            }
            for index in 0..(*acl).AceCount {
                let mut ace = std::ptr::null_mut();
                ok(GetAce(acl, index as u32, &mut ace))?;
                let header = &*(ace as *const ACE_HEADER);
                if header.AceFlags & INHERIT_ONLY_ACE as u8 != 0
                    || header.AceType == ACCESS_DENIED_ACE_TYPE as u8
                {
                    continue;
                }
                if header.AceType != ACCESS_ALLOWED_ACE_TYPE as u8 {
                    return Err(denied("unsupported service image ACL entry"));
                }
                let allowed = &*(ace as *const ACCESS_ALLOWED_ACE);
                // ProgramData grants Users creation and metadata writes on the
                // directory itself. Store operations pin these ancestors, then
                // verify the final path of every opened object before mutation.
                let mask = if data_ancestor {
                    allowed.Mask & !(FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA)
                } else {
                    allowed.Mask
                };
                if dangerous_access(mask, leaf)
                    && !trusted_sid(
                        &sid_text((&allowed.SidStart as *const u32).cast_mut().cast())?,
                        caller,
                    )
                {
                    return Err(denied(
                        "service image path is writable by an unprivileged account",
                    ));
                }
            }
            Ok(())
        })();
        LocalFree(sd);
        check
    }
}
pub(crate) fn final_path(file: &File) -> io::Result<PathBuf> {
    let mut text = vec![0u16; 32768];
    let len = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            text.as_mut_ptr(),
            text.len() as u32,
            0,
        )
    };
    if len == 0 {
        return Err(io::Error::last_os_error());
    }
    if len as usize >= text.len() {
        return Err(denied("service image path is too long"));
    }
    Ok(PathBuf::from(OsString::from_wide(&text[..len as usize])))
}

/// Holds every component against replacement until the caller finishes checking.
struct ProtectedImage {
    _handles: Vec<File>,
    path: PathBuf,
}
fn protected_image(path: &Path, caller: &str) -> io::Result<ProtectedImage> {
    protected_path(path, caller, false)
}

fn protected_path(path: &Path, caller: &str, directories_only: bool) -> io::Result<ProtectedImage> {
    let local = matches!(path.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)));
    if !local || !path.is_absolute() || path.components().any(|p| matches!(p, Component::ParentDir))
    {
        return Err(denied("service image requires a local absolute path"));
    }
    let parent = path.parent().unwrap_or(path);
    let mut parts: Vec<_> = path.ancestors().collect();
    parts.reverse();
    let mut handles = Vec::new();
    for part in parts {
        let directory = directories_only || part != path;
        let handle = unsafe {
            CreateFileW(
                wide(part.as_os_str()).as_ptr(),
                READ_CONTROL | FILE_READ_ATTRIBUTES,
                if directories_only {
                    FILE_SHARE_READ
                } else {
                    FILE_SHARE_READ | FILE_SHARE_WRITE
                },
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT
                    | if directory {
                        FILE_FLAG_BACKUP_SEMANTICS
                    } else {
                        0
                    },
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let file = unsafe { File::from_raw_handle(handle) };
        let mut info = unsafe { std::mem::zeroed::<BY_HANDLE_FILE_INFORMATION>() };
        unsafe {
            ok(GetFileInformationByHandle(file.as_raw_handle(), &mut info))?;
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
            || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
            || (!directory && info.nNumberOfLinks != 1)
        {
            return Err(denied(
                "service image path contains a reparse point, wrong type or multiple links",
            ));
        }
        validate_acl(
            &file,
            caller,
            !directories_only && (part == path || part == parent),
            directories_only,
        )?;
        handles.push(file);
    }
    let path = final_path(handles.last().unwrap())?;
    Ok(ProtectedImage {
        _handles: handles,
        path,
    })
}

/// Pin every ancestor of the SCM-selected store so its path cannot be redirected
/// while the coordinator visits individual credential records.
pub(crate) fn protect_store_parent(root: &Path) -> io::Result<ServiceInstallation> {
    let parent = root
        .parent()
        .ok_or_else(|| denied("service store requires a parent directory"))?;
    Ok(ServiceInstallation {
        _images: vec![protected_path(parent, "S-1-5-32-544", true)?],
    })
}

/// Keep the executable paths pinned through SCM registration. Installation
/// must not turn a desktop-writable extraction directory into LocalService code.
#[must_use = "retain until SCM registration completes"]
pub struct ServiceInstallation {
    _images: Vec<ProtectedImage>,
}

pub fn protect_service_installation(image: &Path) -> io::Result<ServiceInstallation> {
    let protect = || {
        if !image
            .file_name()
            .is_some_and(|name| name.to_string_lossy().eq_ignore_ascii_case("aih.exe"))
        {
            return Err(denied("the service gateway must be named aih.exe"));
        }
        // All service images must be administrator-controlled. The legacy
        // LocalService account can still own shell processes during migration.
        let admins = "S-1-5-32-544";
        let mut images = vec![
            protected_image(image, admins)?,
            protected_image(&image.with_file_name("aih-tty.exe"), admins)?,
        ];
        let helper = image.with_file_name("aih-rdpauth.exe");
        match std::fs::symlink_metadata(&helper) {
            Ok(_) => images.push(protected_image(&helper, admins)?),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        // Missing optional helpers remain unsupported at runtime; the protected
        // program directory prevents another account from adding one later.
        Ok(ServiceInstallation { _images: images })
    };
    protect().map_err(|error| {
        io::Error::new(
            error.kind(),
            format!(
                "refusing unsafe service installation: {error}; use the AIHerd installer or copy aih.exe and its helpers into an administrator-protected directory under Program Files"
            ),
        )
    })
}

/// Ordinary users and arbitrary LocalService peers never qualify for this path.
pub fn verify_guardian(name: &str, pid: u32) -> io::Result<()> {
    if !elevated_administrator()? {
        return Err(denied("service guardian administration requires elevation"));
    }
    let caller = aih_platform::user_sid()?;
    let peer = process(pid)?;
    if token_sid(&token(&peer)?)? != LOCAL_SERVICE {
        return Err(denied("guardian pipe server is not LocalService"));
    }
    let installed = configured_image(name)?;
    let mut image = vec![0u16; 32768];
    let mut length = image.len() as u32;
    unsafe {
        ok(QueryFullProcessImageNameW(
            peer.as_raw_handle(),
            0,
            image.as_mut_ptr(),
            &mut length,
        ))?;
    }
    let image = PathBuf::from(OsString::from_wide(&image[..length as usize]));
    if !image
        .file_name()
        .is_some_and(|s| guardian_image_name(&s.to_string_lossy()))
    {
        return Err(denied("unexpected service guardian image name"));
    }
    let installed = protected_image(&installed, &caller)?;
    let image = protected_image(&image, &caller)?;
    if !installed
        .path
        .parent()
        .unwrap()
        .as_os_str()
        .as_encoded_bytes()
        .eq_ignore_ascii_case(image.path.parent().unwrap().as_os_str().as_encoded_bytes())
    {
        return Err(denied(
            "guardian image is outside the selected SCM installation",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ancestor_create_is_not_replacement_permission() {
        assert!(!dangerous_access(FILE_APPEND_DATA | FILE_READ_DATA, false));
        assert!(dangerous_access(FILE_APPEND_DATA, true));
        for rights in [
            FILE_DELETE_CHILD,
            DELETE,
            WRITE_DAC,
            WRITE_OWNER,
            FILE_WRITE_ATTRIBUTES,
            GENERIC_WRITE,
            GENERIC_ALL,
        ] {
            assert!(dangerous_access(rights, false));
        }
    }
    #[test]
    fn selector_is_exact_and_never_strips_an_unconfigured_suffix() {
        let base = r"\\.\pipe\aiherd-service-Test";
        assert_eq!(
            selected_guardian_service(&format!("{base}-ssh-guardian"), base).as_deref(),
            Some("Test")
        );
        assert_eq!(
            selected_guardian_service(&format!("{base}-SSH-GUARDIAN"), base).as_deref(),
            Some("Test")
        );
        for path in [
            base.to_owned(),
            format!("{base}-tty"),
            format!("{base}-ssh-guardian-extra"),
            format!("{base}Other-ssh-guardian"),
        ] {
            assert!(selected_guardian_service(&path, base).is_none(), "{path}");
        }
        for invalid in [
            r"\\remote\pipe\aiherd-service-Test",
            r"\\.\pipe\aiherd-service-",
            r"\\.\pipe\aiherd-service-a\b",
            r"\\.\pipe\other-Test",
        ] {
            assert!(
                selected_guardian_service(&format!("{invalid}-ssh-guardian"), invalid).is_none()
            );
        }
    }

    #[test]
    fn retained_image_name_allows_only_the_installer_numeric_grammar() {
        for name in [
            "aih.exe",
            "AIH.EXE",
            "aih-retired-10764-1793380000000000000.exe",
        ] {
            assert!(guardian_image_name(name));
        }
        for name in [
            "aih-tty.exe",
            "aih-retired-.exe",
            "aih-retired-1-.exe",
            "aih-retired-x-2.exe",
            "aih-retired-1-2-3.exe",
            "aih-retired-1-2.dll",
            "other/aih.exe",
            "aih.exe:stream",
        ] {
            assert!(!guardian_image_name(name), "{name}");
        }
    }

    #[test]
    fn arbitrary_current_process_cannot_be_a_service_guardian() {
        // Run this same binary as ordinary and elevated accounts. A desktop
        // process never gains guardian identity from elevation or environment.
        let error = verify_guardian(
            &format!("AihMissingTrustTest{}", std::process::id()),
            std::process::id(),
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        if elevated_administrator().unwrap() {
            assert!(error.to_string().contains("not LocalService"), "{error}");
        } else {
            assert!(error.to_string().contains("requires elevation"), "{error}");
        }
    }

    #[test]
    fn image_acl_refuses_world_write_without_requiring_a_herd() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("aih.exe");
        std::fs::write(&path, b"fixture only; never executed").unwrap();
        let caller = aih_platform::user_sid().unwrap();
        let sddl = format!("D:P(A;;FA;;;{caller})(A;;FA;;;SY)(A;;FA;;;BA)(A;;GW;;;WD)");
        unsafe {
            let mut descriptor = std::ptr::null_mut();
            ok(ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide(OsStr::new(&sddl)).as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            ))
            .unwrap();
            let applied = SetFileSecurityW(
                wide(path.as_os_str()).as_ptr(),
                DACL_SECURITY_INFORMATION,
                descriptor,
            );
            LocalFree(descriptor);
            ok(applied).unwrap();
        }
        // Inspect the opened file directly: ancestor ACLs cannot accidentally
        // make this negative pass before the dangerous file ACE is evaluated.
        let file = std::fs::OpenOptions::new().read(true).open(&path).unwrap();
        let error = validate_acl(&file, &caller, true, false).unwrap_err();
        assert!(
            error.to_string().contains("writable by an unprivileged"),
            "{error}"
        );
    }

    #[test]
    #[ignore = "requires an elevated account; run explicitly on the scratch test host"]
    fn elevated_protected_path_and_reparse_regression() {
        assert!(elevated_administrator().unwrap());
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("aih.exe");
        std::fs::write(&path, b"fixture only; never executed").unwrap();
        let caller = aih_platform::user_sid().unwrap();
        let protected = protected_image(&path, &caller).unwrap();
        assert!(protected
            .path
            .file_name()
            .unwrap()
            .as_encoded_bytes()
            .eq_ignore_ascii_case(b"aih.exe"));
        drop(protected);
        let link = directory.path().join("aih-retired-1-2.exe");
        std::os::windows::fs::symlink_file(&path, &link).unwrap();
        let error = match protected_image(&link, &caller) {
            Ok(_) => panic!("reparse image accepted"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("reparse"), "{error}");
    }
}
