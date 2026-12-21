//! Transfer service-owned records without decoding or recreating pairing secrets.
//! The coordinator holds the installation lock and stops the credential owner.
use crate::error::{AppError, Result};
use std::{
    fs::{self, File, OpenOptions},
    io,
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    path::Path,
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::*, *},
    Storage::FileSystem::*,
};

const LEGACY: &str = "S-1-5-19";
struct LocalMemory(*mut std::ffi::c_void);
impl Drop for LocalMemory {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}
fn success(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn transfer_one(file: &File, from: &str, to: &str, apply: bool) -> io::Result<()> {
    let raw = file.as_raw_handle();
    let info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
    let mut descriptor = std::ptr::null_mut();
    let status = unsafe {
        GetSecurityInfo(
            raw,
            SE_FILE_OBJECT,
            info,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut descriptor,
        )
    };
    if status != 0 {
        return Err(io::Error::from_raw_os_error(status as i32));
    }
    let descriptor = LocalMemory(descriptor);
    let mut dacl = std::ptr::null_mut();
    let (mut present, mut defaulted) = (0, 0);
    unsafe {
        success(GetSecurityDescriptorDacl(
            descriptor.0,
            &mut present,
            &mut dacl,
            &mut defaulted,
        ))?
    };
    if present == 0 || dacl.is_null() {
        return Err(io::Error::other("unrestricted service data"));
    }

    // Accept only the private accounts of either side of this transaction.
    // Preserve each ACE's flags and rights, including intentional read-only data.
    let mut text = std::ptr::null_mut();
    let mut len = 0;
    unsafe {
        success(ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor.0,
            SDDL_REVISION_1,
            info,
            &mut text,
            &mut len,
        ))?
    };
    let _text = LocalMemory(text.cast());
    let sddl = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(text, len as usize) })
        .trim_end_matches('\0')
        .to_owned();
    let invalid = || io::Error::other("unexpected owner or access rule in service data");
    let (owner, dacl) = sddl
        .strip_prefix("O:")
        .and_then(|s| s.split_once("D:"))
        .ok_or_else(invalid)?;
    let canonical = |sid: &str| -> String {
        match sid {
            "LS" => LEGACY,
            "SY" => "S-1-5-18",
            "BA" => "S-1-5-32-544",
            other => other,
        }
        .to_owned()
    };
    let allowed =
        |sid: &str| sid == from || sid == to || sid == "S-1-5-18" || sid == "S-1-5-32-544";
    if !allowed(&canonical(owner)) {
        return Err(invalid());
    }
    let mut changed = canonical(owner) == from;
    let mut next = String::from("O:");
    // An elevated administrator can assign the Administrators group as owner
    // without taking SeRestorePrivilege. Future service writes use its own SID.
    next.push_str(if changed { "BA" } else { owner });
    next.push_str("D:P");
    let mut rules = dacl.split_once('(').map_or("", |(_, tail)| tail);
    while !rules.is_empty() {
        let (rule, rest) = rules.split_once(')').ok_or_else(invalid)?;
        let (head, sid) = rule.rsplit_once(';').ok_or_else(invalid)?;
        if !head.starts_with("A;") || head.split(';').count() != 5 || !allowed(&canonical(sid)) {
            return Err(invalid());
        }
        let replace = canonical(sid) == from;
        changed |= replace;
        next.push('(');
        next.push_str(head);
        next.push(';');
        next.push_str(if replace { to } else { sid });
        next.push(')');
        rules = if rest.is_empty() {
            ""
        } else {
            rest.strip_prefix('(').ok_or_else(invalid)?
        };
    }
    if !apply || !changed {
        return Ok(());
    }
    let wide: Vec<u16> = next.encode_utf16().chain(Some(0)).collect();
    let mut replacement = std::ptr::null_mut();
    unsafe {
        success(ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide.as_ptr(),
            SDDL_REVISION_1,
            &mut replacement,
            std::ptr::null_mut(),
        ))?;
        let replacement = LocalMemory(replacement);
        // Set only this opened object. Descendants are validated individually.
        success(SetKernelObjectSecurity(
            raw,
            info | PROTECTED_DACL_SECURITY_INFORMATION,
            replacement.0,
        ))
    }
}

fn visit(path: &Path, from: &str, to: &str, apply: bool) -> io::Result<()> {
    let before = fs::symlink_metadata(path)?;
    let directory = before.is_dir();
    let mut access = READ_CONTROL | FILE_READ_ATTRIBUTES;
    if directory {
        access |= FILE_LIST_DIRECTORY
    }
    if apply {
        access |= WRITE_DAC | WRITE_OWNER
    }
    let pinned = OpenOptions::new()
        .access_mode(access)
        .share_mode(if directory { FILE_SHARE_READ } else { 0 })
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)?;
    // OPEN_REPARSE_POINT covers the leaf. Confirm the physical path of the
    // opened object as well, before any ACL change, including on rollback.
    let physical = crate::local_transport::service_peer::final_path(&pinned)?;
    let requested = path.as_os_str().as_encoded_bytes();
    let actual = physical.as_os_str().as_encoded_bytes();
    if !actual
        .strip_prefix(br"\\?\")
        .unwrap_or(actual)
        .eq_ignore_ascii_case(requested.strip_prefix(br"\\?\").unwrap_or(requested))
    {
        return Err(io::Error::other(
            "service store object resolved outside its selected path",
        ));
    }
    let mut metadata = unsafe { std::mem::zeroed::<BY_HANDLE_FILE_INFORMATION>() };
    unsafe {
        success(GetFileInformationByHandle(
            pinned.as_raw_handle(),
            &mut metadata,
        ))?
    };
    if metadata.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || (metadata.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != directory
        || (!directory && metadata.nNumberOfLinks != 1)
    {
        return Err(io::Error::other(
            "linked or replaced object in gateway state",
        ));
    }
    transfer_one(&pinned, from, to, apply)?;
    if directory {
        for entry in fs::read_dir(path)? {
            visit(&entry?.path(), from, to, apply)?
        }
    }
    Ok(())
}

pub(super) fn transfer(root: &Path, service: &str, rollback: bool, apply: bool) -> Result<()> {
    if !crate::local_transport::service_peer::elevated_administrator()? {
        return Err(AppError::Client(
            "service store migration requires an administrator".into(),
        ));
    }
    let _ancestors = crate::local_transport::service_peer::protect_store_parent(root)?;
    let service_sid = aih_platform::virtual_service_sid(service)?;
    let (from, to) = if rollback {
        (service_sid.as_str(), LEGACY)
    } else {
        (LEGACY, service_sid.as_str())
    };
    visit(root, from, to, apply)?;
    Ok(())
}
